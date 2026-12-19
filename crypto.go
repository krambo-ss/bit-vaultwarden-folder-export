package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Bitwarden's documented encryption scheme. Encrypted values look like
// "2.<iv>|<ciphertext>|<mac>": AES-256-CBC with an HMAC-SHA256.
var encString = regexp.MustCompile(`^\d\.[A-Za-z0-9+/=]+(\|[A-Za-z0-9+/=]+)*$`)

var errDamaged = errors.New("wrong key or damaged data")

type kdf struct{ kind, iterations, memory, parallelism int }

func deriveKey(password, salt string, k kdf) ([]byte, error) {
	if k.iterations < 1 {
		return nil, errors.New("the server sent invalid key settings")
	}
	switch k.kind {
	case 0:
		return pbkdf2.Key(sha256.New, password, []byte(salt), k.iterations, 32)
	case 1:
		if k.memory < 1 || k.memory > 4096 || k.parallelism < 1 || k.parallelism > 255 {
			return nil, errors.New("the server sent invalid key settings")
		}
		hashed := sha256.Sum256([]byte(salt))
		return argon2.IDKey([]byte(password), hashed[:], uint32(k.iterations),
			uint32(k.memory)*1024, uint8(k.parallelism), 32), nil
	}
	return nil, fmt.Errorf("unknown key derivation type %d", k.kind)
}

func mac(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// stretchKey expands 32 bytes into encryption key + MAC key (HKDF-Expand).
func stretchKey(key []byte) []byte {
	return append(mac(key, []byte("enc\x01")), mac(key, []byte("mac\x01"))...)
}

func aesDecrypt(iv, data, tag, key []byte) ([]byte, error) {
	if len(key) != 64 || len(iv) != aes.BlockSize || len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errDamaged
	}
	if !hmac.Equal(mac(key[32:], append(bytes.Clone(iv), data...)), tag) {
		return nil, errDamaged
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, errDamaged
	}
	return out[:len(out)-pad], nil
}

func decryptBytes(value string, key []byte) ([]byte, error) {
	kind, body, _ := strings.Cut(value, ".")
	parts := strings.Split(body, "|")
	if kind != "2" || len(parts) != 3 {
		return nil, fmt.Errorf("unsupported encryption type %s", kind)
	}
	var raw [3][]byte
	for i, p := range parts {
		var err error
		if raw[i], err = base64.StdEncoding.DecodeString(p); err != nil {
			return nil, errDamaged
		}
	}
	return aesDecrypt(raw[0], raw[1], raw[2], key)
}

// decryptFile handles attachments: type byte, 16-byte IV, 32-byte MAC, data.
func decryptFile(blob, key []byte) ([]byte, error) {
	if len(blob) < 65 || blob[0] != 2 {
		return nil, errors.New("unsupported attachment encryption")
	}
	return aesDecrypt(blob[1:17], blob[49:], blob[17:49], key)
}

func encryptText(text string, key []byte) (string, error) {
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return "", err
	}
	pad := aes.BlockSize - len(text)%aes.BlockSize
	data := append([]byte(text), bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(data) + "|" + b64(mac(key[32:], append(bytes.Clone(iv), data...))), nil
}

func decryptOrgKey(value string, private *rsa.PrivateKey) ([]byte, error) {
	kind, body, _ := strings.Cut(value, ".")
	var h hash.Hash
	switch kind {
	case "3":
		h = sha256.New()
	case "4":
		h = sha1.New()
	default:
		return nil, fmt.Errorf("unsupported encryption type %s", kind)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, errDamaged
	}
	return rsa.DecryptOAEP(h, nil, private, raw, nil)
}
