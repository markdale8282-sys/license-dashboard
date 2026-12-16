package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ---------- panel signing key (ECDSA P-256, the key the DEX must trust) ----------

func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("bad pem in " + path)
		}
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			return k, nil
		}
		if k8, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if k, ok := k8.(*ecdsa.PrivateKey); ok {
				return k, nil
			}
		}
		return nil, errors.New("unsupported EC key in " + path)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// spkiBase64 = what goes into the DEX string that Java feeds to KeyFactory.generatePublic
func spkiBase64(k *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

func spkiPEM(k *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// signLeaseDER returns the ASN.1 DER signature that Java's
// Signature("SHA256withECDSA").verify() expects.
func signLeaseDER(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	dig := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, k, dig[:])
}

// ---------- client request HMAC (the key baked into the .so at 0x1e65 / 0x1f03) ----------

func hmacHex(key []byte, msg []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return hex.EncodeToString(m.Sum(nil))
}

func clientKeyBytes(cfg Config) []byte {
	b, err := hex.DecodeString(strings.TrimSpace(cfg.ClientHMACKeyHex))
	if err != nil {
		return nil
	}
	return b
}

// constant-time compare of hex strings, tolerant of case and 0x prefixes
func sigEqual(a, b string) bool {
	a = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "0x"))
	b = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(b), "0x"))
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func deviceHash(id string) string {
	s := md5.Sum([]byte(strings.TrimSpace(id)))
	return hex.EncodeToString(s[:]) // 32 lowercase hex, fits %32[0-9a-f]
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func randomToken(n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	for i := range buf {
		buf[i] = alpha[int(buf[i])%len(alpha)]
	}
	return string(buf)
}

func formatKey(raw string) string {
	// XXXX-XXXX-XXXX-XXXX
	var b strings.Builder
	for i, r := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func newLicenseKey() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no I/O/0/1
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	for i := range buf {
		buf[i] = alpha[int(buf[i])%len(alpha)]
	}
	return formatKey(string(buf))
}

var _ = fmt.Sprintf
