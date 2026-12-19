package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var errWrongPassword = errors.New("wrong master password")

var typeFields = map[int]string{1: "login", 2: "secureNote", 3: "card", 4: "identity",
	5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport"}

const policyDisableExport = 10

type folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type vault struct {
	server   *server
	profile  object
	policies []object
	userKey  []byte
	orgKeys  map[string][]byte
	folders  []folder
	ciphers  []object
	problems []string
}

func openVault(s *server, login, sync object, password string) (*vault, error) {
	v := &vault{server: s, profile: obj(sync["profile"]), policies: objects(sync["policies"]),
		orgKeys: map[string][]byte{}}

	unlock := obj(obj(login["userDecryptionOptions"])["masterPasswordUnlock"])
	salt := str(unlock["salt"])
	if salt == "" {
		salt = strings.ToLower(strings.TrimSpace(str(v.profile["email"])))
	}
	master, err := deriveKey(password, salt, kdf{num(login["kdf"]), num(login["kdfIterations"]),
		num(login["kdfMemory"]), num(login["kdfParallelism"])})
	if err != nil {
		return nil, err
	}
	v.userKey, err = decryptBytes(str(login["key"]), stretchKey(master))
	if errors.Is(err, errDamaged) {
		return nil, errWrongPassword
	}
	if err != nil {
		return nil, err
	}
	v.loadOrgKeys()

	for _, f := range objects(sync["folders"]) {
		id := str(f["id"])
		name := str(v.decrypt(f["name"], v.userKey, "folder "+id))
		if name == "" {
			name = "(unreadable " + id + ")"
		}
		v.folders = append(v.folders, folder{id, name})
	}
	sort.Slice(v.folders, func(i, j int) bool {
		return strings.ToLower(v.folders[i].Name) < strings.ToLower(v.folders[j].Name)
	})
	// Items in the trash are left out, as in Bitwarden's own export.
	v.ciphers = filter(objects(sync["ciphers"]), func(c object) bool { return str(c["deletedDate"]) == "" })
	return v, nil
}

func (v *vault) problem(format string, args ...any) {
	v.problems = append(v.problems, fmt.Sprintf(format, args...))
}

func (v *vault) loadOrgKeys() {
	orgs := objects(v.profile["organizations"])
	if len(orgs) == 0 || str(v.profile["privateKey"]) == "" {
		return
	}
	var private *rsa.PrivateKey
	der, err := decryptBytes(str(v.profile["privateKey"]), v.userKey)
	if err == nil {
		var parsed any
		if parsed, err = x509.ParsePKCS8PrivateKey(der); err == nil {
			private, _ = parsed.(*rsa.PrivateKey)
		}
	}
	if private == nil {
		v.problem("organization keys: cannot read your private key (%v)", err)
		return
	}
	for _, org := range orgs {
		key, err := decryptOrgKey(str(org["key"]), private)
		if err != nil {
			v.problem("organization %s: %v", str(org["name"]), err)
			continue
		}
		v.orgKeys[str(org["id"])] = key
	}
}

// exportBlockedBy names an organization whose policy forbids exports for this
// user. Owners (0) and admins (1) are exempt, as in Bitwarden.
func (v *vault) exportBlockedBy() string {
	for _, p := range v.policies {
		if num(p["type"]) != policyDisableExport || !boolean(p["enabled"]) {
			continue
		}
		for _, org := range objects(v.profile["organizations"]) {
			if org["id"] == p["organizationId"] && num(org["type"]) > 1 {
				return str(org["name"])
			}
		}
	}
	return ""
}

func (v *vault) ciphersIn(folders []folder) (ciphers []object, orgCount int) {
	ids := map[string]bool{}
	for _, f := range folders {
		ids[f.ID] = true
	}
	ciphers = filter(v.ciphers, func(c object) bool { return ids[str(c["folderId"])] })
	for _, c := range ciphers {
		if str(c["organizationId"]) != "" {
			orgCount++
		}
	}
	return ciphers, orgCount
}

// decrypt handles every encrypted string in a value, however deeply nested.
func (v *vault) decrypt(value any, key []byte, where string) any {
	switch x := value.(type) {
	case object:
		out := make(object, len(x))
		for k, inner := range x {
			if k != "uriChecksum" {
				out[k] = v.decrypt(inner, key, where+" > "+k)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, inner := range x {
			out[i] = v.decrypt(inner, key, where)
		}
		return out
	case string:
		if encString.MatchString(x) {
			plain, err := decryptBytes(x, key)
			if err != nil {
				v.problem("%s: %v", where, err)
				return nil
			}
			return string(plain)
		}
	}
	return value
}

func (v *vault) itemKey(c object) ([]byte, error) {
	key := v.userKey
	if org := str(c["organizationId"]); org != "" {
		if key = v.orgKeys[org]; key == nil {
			return nil, errors.New("no key for its organization")
		}
	}
	if own := str(c["key"]); own != "" {
		return decryptBytes(own, key)
	}
	return key, nil
}

// ---------------------------------------------------------------- export

type item struct {
	ID              string `json:"id"`
	OrganizationID  any    `json:"organizationId"`
	FolderID        string `json:"folderId"`
	CollectionIDs   any    `json:"collectionIds"`
	Type            int    `json:"type"`
	Reprompt        int    `json:"reprompt"`
	Name            string `json:"name"`
	Notes           any    `json:"notes"`
	Favorite        bool   `json:"favorite"`
	Fields          []any  `json:"fields"`
	Login           object `json:"login,omitempty"`
	SecureNote      object `json:"secureNote,omitempty"`
	Card            object `json:"card,omitempty"`
	Identity        object `json:"identity,omitempty"`
	SSHKey          object `json:"sshKey,omitempty"`
	BankAccount     object `json:"bankAccount,omitempty"`
	DriversLicense  object `json:"driversLicense,omitempty"`
	Passport        object `json:"passport,omitempty"`
	PasswordHistory []any  `json:"passwordHistory"`
	CreationDate    any    `json:"creationDate"`
	RevisionDate    any    `json:"revisionDate"`
	DeletedDate     any    `json:"deletedDate"`
	ArchivedDate    any    `json:"archivedDate"`
}

type attachment struct {
	path string
	data []byte
}

type export struct {
	Encrypted        bool     `json:"encrypted"`
	Folders          []folder `json:"folders"`
	Items            []item   `json:"items"`
	files            []attachment
	attachmentsFound int
}

func (v *vault) export(folders []folder, ciphers []object, withFiles bool) *export {
	e := &export{Folders: folders, Items: []item{}}
	for _, c := range ciphers {
		e.attachmentsFound += len(list(c["attachments"]))
		key, err := v.itemKey(c)
		if err != nil {
			v.problem("item %s skipped: %v", str(c["id"]), err)
			continue
		}
		it := v.item(c, key)
		e.Items = append(e.Items, it)
		if withFiles {
			for _, a := range objects(c["attachments"]) {
				if f := v.download(a, key, it); f != nil {
					e.files = append(e.files, *f)
				}
			}
		}
	}
	return e
}

func (v *vault) item(c object, key []byte) item {
	id := str(c["id"])
	name := str(v.decrypt(c["name"], key, "item "+id+" > name"))
	where := itemLabel(name, id)
	part := func(field string) any { return v.decrypt(c[field], key, where+" > "+field) }
	details := func(field string) object { return obj(part(field)) }
	listOf := func(field string) []any {
		if l := list(part(field)); l != nil {
			return l
		}
		return []any{}
	}
	it := item{
		ID: id, FolderID: str(c["folderId"]), Type: num(c["type"]), Reprompt: num(c["reprompt"]),
		Name: name, Notes: part("notes"), Favorite: boolean(c["favorite"]),
		Fields: listOf("fields"), PasswordHistory: listOf("passwordHistory"),
		Login: details("login"), SecureNote: details("secureNote"), Card: details("card"),
		Identity: details("identity"), SSHKey: details("sshKey"), BankAccount: details("bankAccount"),
		DriversLicense: details("driversLicense"), Passport: details("passport"),
		CreationDate: c["creationDate"], RevisionDate: c["revisionDate"], ArchivedDate: c["archivedDate"],
	}
	delete(it.Login, "uri") // duplicate of uris[0]
	if typeFields[it.Type] == "" {
		v.problem("%s: unknown item type %d, only its name, notes and custom fields were exported", where, it.Type)
	}
	return it
}

func itemLabel(name, id string) string {
	if name == "" {
		name = id
	}
	return "item '" + name + "'"
}

var unsafeChars = regexp.MustCompile(`[\x00-\x1f<>:"/\\|?*]`)

func (v *vault) download(a object, itemKey []byte, it item) *attachment {
	id, where := str(a["id"]), itemLabel(it.Name, it.ID)
	name := str(v.decrypt(a["fileName"], itemKey, where+" > attachment name"))
	if name == "" {
		name = id
	}
	key, err := itemKey, error(nil)
	if own := str(a["key"]); own != "" {
		key, err = decryptBytes(own, itemKey)
	}
	var data []byte
	if err == nil {
		// The link carries its own token and may point at S3, so no login token here.
		data, err = v.server.request(str(a["url"]), nil, false)
	}
	if err == nil {
		data, err = decryptFile(data, key)
	}
	if err != nil {
		v.problem("%s > attachment '%s': %v", where, name, err)
		return nil
	}
	safe := strings.Trim(unsafeChars.ReplaceAllString(name, "_"), ". ")
	prefix := id
	if len(prefix) > 8 {
		prefix = prefix[:8] // keeps two attachments with the same name apart
	}
	return &attachment{"attachments/" + it.ID + "/" + prefix + "_" + safe, data}
}

// ---------------------------------------------------------------- formats

func toJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	return out.Bytes(), err
}

func (e *export) json() ([]byte, error) { return toJSON(e) }

// encryptedJSON is Bitwarden's password-protected export, importable in any
// Bitwarden-compatible web vault.
func (e *export) encryptedJSON(password string) ([]byte, error) {
	const iterations = 600_000
	plain, err := e.json()
	if err != nil {
		return nil, err
	}
	random := make([]byte, 32)
	rand.Read(random)
	salt := base64.StdEncoding.EncodeToString(random[:16])
	key, err := deriveKey(password, salt, kdf{kind: 0, iterations: iterations})
	if err != nil {
		return nil, err
	}
	key = stretchKey(key)
	check, err := encryptText(formatUUID(random[16:], 4), key)
	if err != nil {
		return nil, err
	}
	data, err := encryptText(string(plain), key)
	if err != nil {
		return nil, err
	}
	return toJSON(struct {
		Encrypted         bool   `json:"encrypted"`
		PasswordProtected bool   `json:"passwordProtected"`
		Salt              string `json:"salt"`
		KdfType           int    `json:"kdfType"`
		KdfIterations     int    `json:"kdfIterations"`
		Check             string `json:"encKeyValidation_DO_NOT_EDIT"`
		Data              string `json:"data"`
	}{true, true, salt, 0, iterations, check, data})
}

func (e *export) zip() ([]byte, error) {
	data, err := e.json()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, f := range append([]attachment{{"data.json", data}}, e.files...) {
		w, err := archive.Create(f.path)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	err = archive.Close()
	return out.Bytes(), err
}

// csv uses Bitwarden's layout, which only has room for logins and notes.
func (e *export) csv() (data []byte, skipped int, err error) {
	names := map[string]string{}
	for _, f := range e.Folders {
		names[f.ID] = f.Name
	}
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.Write([]string{"folder", "favorite", "type", "name", "notes", "fields", "reprompt",
		"login_uri", "login_username", "login_password", "login_totp"})
	for _, it := range e.Items {
		if it.Type != 1 && it.Type != 2 {
			skipped++
			continue
		}
		kind, favorite := "login", ""
		if it.Type == 2 {
			kind = "note"
		}
		if it.Favorite {
			favorite = "1"
		}
		var fields, uris []string
		for _, f := range objects(it.Fields) {
			fields = append(fields, str(f["name"])+": "+str(f["value"]))
		}
		for _, u := range objects(it.Login["uris"]) {
			uris = append(uris, str(u["uri"]))
		}
		w.Write([]string{names[it.FolderID], favorite, kind, it.Name, str(it.Notes),
			strings.Join(fields, "\n"), fmt.Sprint(it.Reprompt), strings.Join(uris, ","),
			str(it.Login["username"]), str(it.Login["password"]), str(it.Login["totp"])})
	}
	w.Flush()
	return out.Bytes(), skipped, w.Error()
}
