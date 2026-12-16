package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"mime"
	"net"
	"net/http"
	"strings"
)

type Server struct {
	cfg   Config
	store *Store
	key   *ecdsaKey
}

type ecdsaKey = ecdsaPriv

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// health/probe
		writeJSON(w, 200, map[string]any{"status": "ok", "ok": true, "service": "ros-license-panel"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, errBody("method not allowed", "E_METHOD"))
		return
	}
	if s.cfg.RequiredPath != "" && r.URL.Path != s.cfg.RequiredPath {
		writeJSON(w, 404, errBody("unknown endpoint", "E_PATH"))
		return
	}

	body, err := readBody(r)
	if err != nil {
		writeJSON(w, 400, errBody("body read failed", "E_BODY"))
		return
	}
	raw := string(body)

	// ---- optional request HMAC check (the client key is baked into the .so) ----
	if s.cfg.EnforceClientHMAC {
		key := s.key.hmacKey
		want := hmacHex(key, body)
		got := ""
		for _, h := range s.cfg.HMACHeaderNames {
			if v := r.Header.Get(h); v != "" {
				got = strings.TrimSpace(strings.TrimPrefix(v, "sha256="))
				got = strings.Trim(strings.TrimSpace(got), "\"")
				break
			}
		}
		if got == "" {
			got = r.Header.Get("X-Hmac")
		}
		if !sigEqual(got, want) {
			log.Printf("auth: hmac mismatch from %s", clientIP(r))
			writeJSON(w, 401, errBody("signature rejected", "E_HMAC"))
			return
		}
	}

	// ---- pull the license key + device id out of whatever shape the client sent ----
	fields := map[string]any{}
	if json.Valid(body) {
		_ = json.Unmarshal(body, &fields)
	} else if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "application/x-www-form-urlencoded" {
		_ = r.ParseForm()
		for k := range r.PostForm {
			fields[k] = r.PostForm.Get(k)
		}
	} else {
		fields["key"] = strings.TrimSpace(raw)
	}

	licKey := findString(fields, s.cfg.KeyFields)
	hwidRaw := findString(fields, s.cfg.HwidFields)
	if licKey == "" {
		// last resort: any XXXX-XXXX-XXXX-XXXX looking token anywhere in the body
		licKey = scanForKey(raw)
	}
	if licKey == "" {
		writeJSON(w, 400, errBody("license key missing", "E_NOKEY"))
		return
	}
	licKey = canonKey(licKey)
	if s.cfg.TrimKeyDashes {
		licKey = strings.ReplaceAll(licKey, "-", "")
	}

	hwidHash := ""
	if hwidRaw != "" {
		hwidHash = deviceHash(hwidRaw)
	}

	lic := s.store.Get(licKey)
	if lic == nil {
		writeJSON(w, 403, errBody("License expired or rejected. Check your key or device binding.", "E_UNKNOWN"))
		return
	}
	if lic.Revoked {
		writeJSON(w, 403, errBody("License authorization ended (L04). Close this game session and reopen it.", "E_REVOKED"))
		return
	}
	if nowUnix() > lic.ExpiresAt {
		writeJSON(w, 403, errBody("License expired or rejected. Check your key or device binding.", "E_EXPIRED"))
		return
	}
	// device binding
	if hwidHash != "" {
		if lic.HwidHash == "" {
			if s.cfg.BindOnFirstUse {
				s.store.Bind(licKey, hwidHash, hwidRaw, clientIP(r))
			}
		} else if lic.HwidHash != hwidHash {
			s.store.Bind(licKey, "", "", clientIP(r)) // only bumps counters when already bound
			writeJSON(w, 403, errBody("License expired or rejected. Check your key or device binding.", "E_HWID"))
			return
		} else {
			s.store.Bind(licKey, hwidHash, hwidRaw, clientIP(r))
		}
	}
	issued := nowUnix()
	ttl := s.cfg.LeaseTTLSeconds
	exp := issued + ttl
	if exp > lic.ExpiresAt {
		exp = lic.ExpiresAt
	}
	caps := lic.Caps
	if caps == 0 {
		caps = s.cfg.DefaultCaps
	}
	if hwidHash == "" {
		hwidHash = "00000000000000000000000000000000"
	}

	lease, err := buildLease(s.cfg, s.key.hmacKey, exp, hwidHash, issued, ttl, caps)
	if err != nil {
		log.Printf("lease build: %v", err)
		writeJSON(w, 500, errBody("internal error", "E_LEASE"))
		return
	}

	der, err := signLeaseDER(s.key.priv, []byte(lease))
	if err != nil {
		writeJSON(w, 500, errBody("internal error", "E_SIGN"))
		return
	}
	sig := base64.StdEncoding.EncodeToString(der)
	if strings.EqualFold(s.cfg.SigEncoding, "hex") {
		sig = hex.EncodeToString(der)
	}

	resp := map[string]any{
		"status":    "ok",
		"ok":        true,
		"success":   true,
		"lease":     lease,
		"signature": sig,
		"sig":       sig,
		"expires_at": exp,
		"exp":       exp,
		"caps":      caps,
		"claims": map[string]any{
			"exp": exp, "hwid": hwidHash, "issued": issued, "ttl": ttl, "caps": caps,
		},
	}
	if s.cfg.WideResponse {
		for _, alias := range s.cfg.FieldAliases {
			resp[alias] = lease
		}
		resp["licenseKey"] = licKey
		resp["leaseExpiresAt"] = exp
		resp["lease_expires_at"] = exp
		resp["ttl"] = ttl
	}
	log.Printf("auth ok key=%s hwid=%s ip=%s exp=%d", licKey, short(hwidHash), clientIP(r), exp)
	writeJSON(w, 200, resp)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func errBody(msg, code string) map[string]any {
	return map[string]any{
		"status":  "error",
		"ok":      false,
		"success": false,
		"error":   msg,
		"message": msg,
		"code":    code,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > 1<<20 {
				return buf, nil
			}
		}
		if err != nil {
			break
		}
	}
	return buf, nil
}

func clientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return strings.TrimSpace(strings.Split(v, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// findString looks for any of the candidate field names anywhere in the JSON tree.
func findString(m map[string]any, names []string) string {
	lower := make(map[string]string, len(names))
	for _, n := range names {
		lower[strings.ToLower(n)] = n
	}
	if v := walkFind(m, lower, 0); v != "" {
		return v
	}
	return ""
}

func walkFind(v any, names map[string]string, depth int) string {
	if depth > 6 {
		return ""
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if _, ok := names[strings.ToLower(k)]; ok {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
		for _, val := range t {
			if s := walkFind(val, names, depth+1); s != "" {
				return s
			}
		}
	case []any:
		for _, val := range t {
			if s := walkFind(val, names, depth+1); s != "" {
				return s
			}
		}
	}
	return ""
}

func scanForKey(s string) string {
	var cur []byte
	flush := func() string {
		if len(cur) == 16 || len(cur) == 19 {
			return string(cur)
		}
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		if (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '9') || c == '-' {
			cur = append(cur, c)
			continue
		}
		if k := flush(); k != "" {
			return k
		}
		cur = cur[:0]
	}
	return flush()
}
