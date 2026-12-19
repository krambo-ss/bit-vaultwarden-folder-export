// vw-folder-export exports the entries of specific Vaultwarden folders.
//
// Vaultwarden only ever returns encrypted data, so this tool logs in with the
// personal API key, downloads the encrypted vault, decrypts it on this machine
// with the master password and writes only the chosen folders. The master
// password is never sent to the server and nothing in the vault is changed.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const version = "1.0.0"

const usage = `Export the entries of specific Vaultwarden folders (version ` + version + `)

Double-click it, or run it without options, to be guided through the export.

Examples:
  vw-folder-export.exe --url https://vault.example.com --list
  vw-folder-export.exe --url https://vault.example.com --folder "Work" --subfolders
  vw-folder-export.exe --url https://vault.example.com --folder "Work" --format encrypted-json

Options:
  --url URL          Vaultwarden address
  --folder NAME      folder to export; repeat for several
  --subfolders       also export nested folders
  --list             list the folders and stop
  --format FORMAT    json            everything except attachments (default)
                     encrypted-json  the same, protected by a password you choose
                     zip             json plus the decrypted attachments
                     csv             logins and secure notes only
  --include-org      also export organization items you filed in these folders
  --output FILE      output file name
  --ca-file PEM      certificate of your private CA, if Windows does not trust it already

For unattended use, set these environment variables instead of answering prompts:
  VW_URL, BW_CLIENTID, BW_CLIENTSECRET, BW_PASSWORD, VW_EXPORT_PASSWORD
`

var formats = []struct{ name, label string }{
	{"json", "JSON - everything except attachments, NOT encrypted"},
	{"encrypted-json", "Encrypted JSON - the same, protected by a password you choose"},
	{"zip", "ZIP - JSON plus attachments, NOT encrypted"},
	{"csv", "CSV - logins and secure notes only, NOT encrypted"},
}

// stdin is shared by all prompts. On a Windows console Go reads it as Unicode,
// so accented or Greek characters in passwords arrive intact.
var stdin = bufio.NewReader(os.Stdin)

func info(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

type nameList []string

func (n *nameList) String() string     { return strings.Join(*n, ", ") }
func (n *nameList) Set(v string) error { *n = append(*n, v); return nil }

type options struct {
	url, format, output, caFile string
	folders                     nameList
	subfolders, list, org       bool
	guided                      bool
}

func parseOptions() (options, error) {
	var o options
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.StringVar(&o.url, "url", "", "")
	flag.Var(&o.folders, "folder", "")
	flag.BoolVar(&o.subfolders, "subfolders", false, "")
	flag.BoolVar(&o.list, "list", false, "")
	flag.StringVar(&o.format, "format", "", "")
	flag.BoolVar(&o.org, "include-org", false, "")
	flag.StringVar(&o.output, "output", "", "")
	flag.StringVar(&o.caFile, "ca-file", "", "")
	flag.Parse()
	if flag.NArg() > 0 {
		return o, fmt.Errorf("unexpected %q - put folder names with spaces in quotes", flag.Arg(0))
	}
	if o.format != "" {
		known := false
		for _, f := range formats {
			known = known || f.name == o.format
		}
		if !known {
			return o, fmt.Errorf("unknown format %q - use json, encrypted-json, zip or csv", o.format)
		}
	}
	o.guided = len(o.folders) == 0 && !o.list
	return o, nil
}

// ---------------------------------------------------------------- prompts

func readLine() (string, error) {
	line, err := stdin.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", errors.New("no input available")
	}
	return line, nil
}

// ask returns the environment variable if set, otherwise prompts until
// something is typed.
func ask(env, prompt string, secret bool) (string, error) {
	if v := os.Getenv(env); env != "" && v != "" {
		return v, nil
	}
	for {
		fmt.Fprint(os.Stderr, prompt)
		var line string
		var err error
		if secret {
			restore := hideInput()
			line, err = readLine()
			restore()
			fmt.Fprintln(os.Stderr)
		} else {
			line, err = readLine()
			line = strings.TrimSpace(line)
		}
		if err != nil {
			return "", err
		}
		if line != "" {
			return line, nil
		}
	}
}

func askYesNo(prompt string) (bool, error) {
	fmt.Fprint(os.Stderr, prompt+" [y/N]: ")
	line, err := readLine()
	if err != nil {
		return false, err
	}
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes", nil
}

func askFormat() (string, error) {
	info("\nFormat:")
	for i, f := range formats {
		info("%4d  %s", i+1, f.label)
	}
	for {
		line, err := ask("", "Format number: ", false)
		if err != nil {
			return "", err
		}
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(formats) {
			return formats[n-1].name, nil
		}
		info("Please enter a number from 1 to %d.", len(formats))
	}
}

func askExportPassword() (string, error) {
	const env = "VW_EXPORT_PASSWORD"
	if v := os.Getenv(env); v != "" {
		return v, nil
	}
	for {
		first, err := ask(env, "Password to protect the export file: ", true)
		if err != nil {
			return "", err
		}
		second, err := ask(env, "Repeat it: ", true)
		if err != nil {
			return "", err
		}
		if first == second {
			return first, nil
		}
		info("The two passwords differ, try again.")
	}
}

// ---------------------------------------------------------------- folders

func printFolders(v *vault) {
	counts := map[string]int{}
	for _, c := range v.ciphers {
		counts[str(c["folderId"])]++
	}
	for i, f := range v.folders {
		fmt.Printf("%4d  %s  (%d items)\n", i+1, f.Name, counts[f.ID])
	}
}

func pickFolders(v *vault, names []string) ([]folder, error) {
	if len(v.folders) == 0 {
		return nil, errors.New("this vault has no folders")
	}
	if len(names) > 0 {
		return findFolders(v, names)
	}
	fmt.Println("\nFolders:")
	printFolders(v)
	for {
		line, err := ask("", "Folder number(s) to export, separated by commas: ", false)
		if err != nil {
			return nil, err
		}
		picked, ok := map[int]bool{}, true
		for _, part := range strings.Split(line, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || n < 1 || n > len(v.folders) {
				ok = false
				break
			}
			picked[n-1] = true
		}
		if !ok {
			info("Please enter numbers from the list, for example: 1,3")
			continue
		}
		var chosen []folder
		for i, f := range v.folders {
			if picked[i] {
				chosen = append(chosen, f)
			}
		}
		return chosen, nil
	}
}

func findFolders(v *vault, names []string) ([]folder, error) {
	var chosen []folder
	for _, name := range names {
		var exact, loose []folder
		for _, f := range v.folders {
			if f.Name == name {
				exact = append(exact, f)
			} else if strings.EqualFold(f.Name, name) {
				loose = append(loose, f)
			}
		}
		if exact == nil {
			exact = loose
		}
		if exact == nil {
			return nil, fmt.Errorf("no folder called %q - use --list to see them all", name)
		}
		for _, f := range exact {
			if !contains(chosen, f) {
				chosen = append(chosen, f)
			}
		}
	}
	return chosen, nil
}

func contains(list []folder, f folder) bool {
	for _, x := range list {
		if x == f {
			return true
		}
	}
	return false
}

// subfoldersOf finds nested folders. Bitwarden nests by name only:
// "Work/Servers" sits under "Work".
func subfoldersOf(v *vault, chosen []folder) []folder {
	var children []folder
	for _, f := range v.folders {
		for _, parent := range chosen {
			if strings.HasPrefix(f.Name, parent.Name+"/") && !contains(chosen, f) {
				children = append(children, f)
				break
			}
		}
	}
	return children
}

// ---------------------------------------------------------------- main flow

func unlockVault(s *server, login object) (*vault, error) {
	sync, err := s.json("/api/sync?excludeDomains=true", nil)
	if err != nil {
		return nil, err
	}
	fromEnv := os.Getenv("BW_PASSWORD") != ""
	for attempt := 1; ; attempt++ {
		password, err := ask("BW_PASSWORD", "Master password (hidden while you type): ", true)
		if err != nil {
			return nil, err
		}
		info("Unlocking...")
		v, err := openVault(s, login, sync, password)
		if errors.Is(err, errWrongPassword) && !fromEnv && attempt < 3 {
			info("Wrong master password, try again.")
			continue
		}
		return v, err
	}
}

// run returns the exit code: 0 all good, 2 exported but incomplete.
func run(o options) (int, error) {
	var err error
	if o.guided {
		info("Vaultwarden folder export\n\n" +
			"You need your personal API key: in the web vault, open Settings > Security >\n" +
			"Keys > View API key.\n")
	}
	if o.url == "" {
		if o.url, err = ask("VW_URL", "Vaultwarden address (https://...): ", false); err != nil {
			return 1, err
		}
	}
	s, err := newServer(o.url, o.caFile)
	if err != nil {
		return 1, err
	}
	clientID, err := ask("BW_CLIENTID", "API key client_id (user.xxxx): ", false)
	if err != nil {
		return 1, err
	}
	if !strings.HasPrefix(clientID, "user.") {
		return 1, errors.New("the client_id must start with 'user.' - use your personal API key")
	}
	clientSecret, err := ask("BW_CLIENTSECRET", "API key client_secret (hidden while you type): ", true)
	if err != nil {
		return 1, err
	}
	login, err := s.login(clientID, strings.TrimSpace(clientSecret))
	if err != nil {
		return 1, err
	}
	v, err := unlockVault(s, login)
	if err != nil {
		return 1, err
	}
	if o.list {
		printFolders(v)
		return 0, nil
	}
	if org := v.exportBlockedBy(); org != "" {
		return 1, fmt.Errorf("the organization %q has a policy that forbids vault exports", org)
	}

	folders, err := pickFolders(v, o.folders)
	if err != nil {
		return 1, err
	}
	if children := subfoldersOf(v, folders); len(children) > 0 {
		if o.guided && !o.subfolders {
			if o.subfolders, err = askYesNo(fmt.Sprintf("Also export the %d subfolder(s)?", len(children))); err != nil {
				return 1, err
			}
		}
		if o.subfolders {
			folders = append(folders, children...)
		} else if !o.guided {
			info("Note: %d subfolder(s) not included - add --subfolders to export them too.", len(children))
		}
	}

	ciphers, orgCount := v.ciphersIn(folders)
	if orgCount > 0 {
		if o.guided && !o.org {
			if o.org, err = askYesNo(fmt.Sprintf("Also export the %d organization item(s) in there?", orgCount)); err != nil {
				return 1, err
			}
		}
		if !o.org {
			if !o.guided {
				info("Note: %d organization item(s) left out - add --include-org to export them.", orgCount)
			}
			ciphers = filter(ciphers, func(c object) bool { return str(c["organizationId"]) == "" })
		}
	}
	visible := filter(ciphers, func(c object) bool { return c["viewPassword"] != false })
	if hidden := len(ciphers) - len(visible); hidden > 0 {
		info("Note: %d item(s) left out because their organization hides the passwords from you.", hidden)
	}
	if ciphers = visible; len(ciphers) == 0 {
		return 1, errors.New("nothing to export in the chosen folder(s)")
	}
	if o.format == "" {
		o.format = "json"
		if o.guided {
			if o.format, err = askFormat(); err != nil {
				return 1, err
			}
		}
	}

	e := v.export(folders, ciphers, o.format == "zip")
	if e.attachmentsFound > 0 && o.format != "zip" {
		info("Note: %d attachment(s) not included - use the zip format to get them.", e.attachmentsFound)
	}
	count, extension := len(e.Items), "json"
	var data []byte
	switch o.format {
	case "csv":
		var skipped int
		data, skipped, err = e.csv()
		extension, count = "csv", count-skipped
		if skipped > 0 {
			info("Note: %d item(s) left out - CSV only holds logins and secure notes.", skipped)
		}
	case "zip":
		extension = "zip"
		data, err = e.zip()
	case "encrypted-json":
		var password string
		if password, err = askExportPassword(); err == nil {
			data, err = e.encryptedJSON(password)
		}
	default:
		data, err = e.json()
	}
	if err != nil {
		return 1, err
	}

	if o.output == "" {
		o.output = "vaultwarden_export_" + time.Now().Format("20060102_150405") + "." + extension
	}
	if err := writeNew(o.output, data); err != nil {
		return 1, err
	}
	path, err := filepath.Abs(o.output)
	if err != nil {
		path = o.output
	}
	extra := ""
	if o.format == "zip" {
		extra = fmt.Sprintf(" and %d attachment(s)", len(e.files))
	}
	info("\nExported %d item(s)%s from %d folder(s) to:\n  %s", count, extra, len(folders), path)
	if o.format != "encrypted-json" {
		info("The file is NOT encrypted: delete it as soon as you are done with it.")
	}
	if len(v.problems) > 0 {
		info("\nINCOMPLETE - %d thing(s) could not be exported:", len(v.problems))
		for _, p := range v.problems {
			info("  - %s", p)
		}
		return 2, nil
	}
	return 0, nil
}

// writeNew never overwrites a file.
func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists - choose another name with --output", path)
	}
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func main() {
	o, err := parseOptions()
	code := 1
	if err == nil {
		code, err = run(o)
	}
	if err != nil {
		info("\nError: %v", err)
	}
	if ownsConsole() { // started by double-click: keep the window open
		fmt.Fprint(os.Stderr, "\nPress Enter to close this window.")
		stdin.ReadString('\n')
	}
	os.Exit(code)
}
