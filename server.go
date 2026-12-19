package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// Vaultwarden hides SSH keys from clients that do not report a recent version.
const clientVersion = "2026.1.0"

type object = map[string]any

type server struct {
	url, token string
	client     *http.Client
}

func newServer(address, caFile string) (*server, error) {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("not a valid server address: %s", address)
	}
	if h := u.Hostname(); u.Scheme == "http" && h != "localhost" && h != "127.0.0.1" && h != "::1" {
		info("WARNING: plain http - your API key will cross the network unencrypted.")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate in PEM format", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &server{url: address, client: &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute,
		// Never forward the API secret or access token to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (s *server) request(address string, form url.Values, sendToken bool) ([]byte, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, address, body)
	if err != nil {
		return nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vw-folder-export/"+version)
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", clientVersion)
	if sendToken && s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the full error would repeat the address, with its download token
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, fmt.Errorf("cannot trust the server's certificate: %v\n"+
				"For a private certificate authority, install its certificate in Windows or pass it with --ca-file", err)
		}
		return nil, fmt.Errorf("cannot reach the server: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("connection problem: %v", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("the server redirects to %s - use that address instead", resp.Header.Get("Location"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from the server: %s", resp.StatusCode, errorText(data, resp))
	}
	return data, nil
}

func errorText(data []byte, resp *http.Response) string {
	if body, err := parseObject(data); err == nil {
		if m := str(obj(body["errorModel"])["message"]); m != "" {
			return m
		}
		if m := str(body["message"]); m != "" {
			return m
		}
	}
	return http.StatusText(resp.StatusCode)
}

func (s *server) json(path string, form url.Values) (object, error) {
	data, err := s.request(s.url+path, form, true)
	if err != nil {
		return nil, err
	}
	body, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("%s did not return JSON. Is the address right, and is a login page "+
			"(SSO, Authelia...) in front of it?", s.url)
	}
	return body, nil
}

func (s *server) login(clientID, clientSecret string) (object, error) {
	answer, err := s.json("/identity/connect/token", url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {"api"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"deviceType":    {"23"}, // Windows CLI
		"deviceName":    {"vw-folder-export"},
		// A fixed id, so repeated runs do not pile up in the device list.
		"deviceIdentifier": {fixedUUID("vw-folder-export:" + clientID)},
	})
	if err != nil {
		return nil, err
	}
	if s.token = str(answer["access_token"]); s.token == "" || str(answer["key"]) == "" {
		return nil, errors.New("the server's login answer is incomplete - does this account have a master password?")
	}
	return answer, nil
}

func formatUUID(b []byte, version byte) string {
	b[6], b[8] = b[6]&0x0f|version<<4, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func fixedUUID(name string) string {
	h := sha1.Sum([]byte(name))
	return formatUUID(h[:16], 5)
}

// ---------------------------------------------------------------- JSON helpers

func parseObject(data []byte) (object, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var body object
	if err := decoder.Decode(&body); err != nil {
		return nil, err
	}
	return camelKeys(body).(object), nil
}

// camelKeys normalises older Vaultwarden versions, which use PascalCase names.
func camelKeys(value any) any {
	switch v := value.(type) {
	case object:
		out := make(object, len(v))
		for k, x := range v {
			r := []rune(k)
			if len(r) > 0 {
				r[0] = unicode.ToLower(r[0])
			}
			out[string(r)] = camelKeys(x)
		}
		return out
	case []any:
		for i := range v {
			v[i] = camelKeys(v[i])
		}
	}
	return value
}

// These return the zero value when the field is missing or of another type.
func str(v any) string   { s, _ := v.(string); return s }
func obj(v any) object   { o, _ := v.(object); return o }
func list(v any) []any   { l, _ := v.([]any); return l }
func boolean(v any) bool { b, _ := v.(bool); return b }
func num(v any) int {
	n, _ := v.(json.Number)
	i, _ := n.Int64()
	return int(i)
}

func objects(v any) []object {
	var out []object
	for _, x := range list(v) {
		if o := obj(x); o != nil {
			out = append(out, o)
		}
	}
	return out
}

func filter(in []object, keep func(object) bool) []object {
	var out []object
	for _, o := range in {
		if keep(o) {
			out = append(out, o)
		}
	}
	return out
}
