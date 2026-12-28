package provenance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

const MinKeyLen = 16

var ErrWeakKey = errors.New("provenance: tenant key must be at least 16 bytes")

func ValidateKey(key []byte) error {
	if len(key) < MinKeyLen {
		return ErrWeakKey
	}
	return nil
}

func ContentID(key, data []byte) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return "cid:" + hex.EncodeToString(mac.Sum(nil)), nil
}

func ContentIDReader(key []byte, r io.Reader) (string, int64, error) {
	if err := ValidateKey(key); err != nil {
		return "", 0, err
	}
	mac := hmac.New(sha256.New, key)
	n, err := io.Copy(mac, r)
	if err != nil {
		return "", n, err
	}
	return "cid:" + hex.EncodeToString(mac.Sum(nil)), n, nil
}

func ContentIDForPath(key []byte, path string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	norm, err := NormalizePath(path)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("path\x00" + norm))
	return "path:" + hex.EncodeToString(mac.Sum(nil)), nil
}

func NormalizePath(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "", errors.New("provenance: empty path")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = filepath.ToSlash(filepath.Clean(p))
	p = strings.TrimPrefix(p, "./")
	return p, nil
}
