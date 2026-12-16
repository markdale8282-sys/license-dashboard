package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) adminGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Admin-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if s.cfg.AdminToken == "" || !sigEqual(strings.TrimSpace(got), s.cfg.AdminToken) {
			writeJSON(w, 401, errBody("unauthorized", "E_ADMIN"))
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAdminAPI(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(r.URL.Path, "/admin/api/")
	switch action {
	case "stats":
		writeJSON(w, 200, map[string]any{"ok": true, "stats": s.store.Stats()})
	case "list":
		writeJSON(w, 200, map[string]any{"ok": true, "licenses": s.store.List()})
	case "issue":
		var req struct {
			Days  int    `json:"days"`
			Caps  int    `json:"caps"`
			Note  string `json:"note"`
			Key   string `json:"key"`
			Count int    `json:"count"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, errBody("bad json", "E_JSON"))
			return
		}
		if req.Days == 0 {
			req.Days = s.cfg.DefaultDays
		}
		if req.Caps == 0 {
			req.Caps = s.cfg.DefaultCaps
		}
		if req.Count <= 0 {
			req.Count = 1
		}
		if req.Count > 200 {
			req.Count = 200
		}
		out := []string{}
		for i := 0; i < req.Count; i++ {
			k := ""
			if i == 0 {
				k = canonKey(req.Key)
			}
			l, err := s.store.Create(req.Days, req.Caps, req.Note, k)
			if err != nil {
				writeJSON(w, 400, errBody(err.Error(), "E_ISSUE"))
				return
			}
			out = append(out, l.Key)
		}
		writeJSON(w, 200, map[string]any{"ok": true, "keys": out})
	case "revoke", "unrevoke":
		key := canonKey(r.URL.Query().Get("key"))
		ok := s.store.SetRevoked(key, action == "revoke")
		writeJSON(w, 200, map[string]any{"ok": ok})
	case "rebind":
		ok := s.store.Rebind(canonKey(r.URL.Query().Get("key")))
		writeJSON(w, 200, map[string]any{"ok": ok})
	case "delete":
		ok := s.store.Delete(canonKey(r.URL.Query().Get("key")))
		writeJSON(w, 200, map[string]any{"ok": ok})
	case "setexpiry":
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		if days == 0 {
			days = s.cfg.DefaultDays
		}
		ok := s.store.SetExpiry(canonKey(r.URL.Query().Get("key")), days)
		writeJSON(w, 200, map[string]any{"ok": ok})
	case "pubkey":
		b64, _ := spkiBase64(s.key.priv)
		pem, _ := spkiPEM(s.key.priv)
		writeJSON(w, 200, map[string]any{"ok": true, "spki_base64": b64, "pem": pem})
	default:
		writeJSON(w, 404, errBody("unknown action", "E_ACTION"))
	}
}
