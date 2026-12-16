package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type License struct {
	Key       string `json:"key"`
	HwidHash  string `json:"hwid_hash,omitempty"`
	HwidRaw   string `json:"hwid_raw,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
	Caps      int    `json:"caps"`
	Revoked   bool   `json:"revoked"`
	Note      string `json:"note,omitempty"`
	CreatedAt int64  `json:"created_at"`
	SeenAt    int64  `json:"seen_at"`
	SeenCount int64  `json:"seen_count"`
	LastIP    string `json:"last_ip,omitempty"`
}

type Store struct {
	mu   sync.Mutex
	path string
	Keys map[string]*License `json:"keys"`
	Log  []string            `json:"log"`
}

func openStore(path string) (*Store, error) {
	s := &Store{path: path, Keys: map[string]*License{}}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, s); err != nil {
			return nil, err
		}
		if s.Keys == nil {
			s.Keys = map[string]*License{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if len(s.Log) > 500 {
		s.Log = s.Log[len(s.Log)-500:]
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) note(msg string) {
	s.Log = append(s.Log, time.Now().Format("2006-01-02 15:04:05")+" "+msg)
}

func (s *Store) Create(days int, caps int, noteText string, key string) (*License, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == "" {
		for i := 0; i < 8; i++ {
			cand := newLicenseKey()
			if _, ok := s.Keys[cand]; !ok {
				key = cand
				break
			}
		}
	}
	if key == "" {
		return nil, errors.New("keygen failed")
	}
	if _, ok := s.Keys[key]; ok {
		return nil, errors.New("key already exists")
	}
	l := &License{
		Key:       key,
		Caps:      caps,
		Note:      noteText,
		CreatedAt: nowUnix(),
		ExpiresAt: nowUnix() + int64(days)*86400,
	}
	s.Keys[key] = l
	s.note("issued " + key + " days=" + itoa(days))
	return l, s.save()
}

func (s *Store) Get(key string) *License {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Keys[key]
}

func (s *Store) Bind(key, hwidHash, hwidRaw, ip string) *License {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Keys[key]
	if l == nil {
		return nil
	}
	if l.HwidHash == "" {
		l.HwidHash = hwidHash
		l.HwidRaw = hwidRaw
	}
	l.SeenAt = nowUnix()
	l.SeenCount++
	l.LastIP = ip
	return l
}

func (s *Store) SetRevoked(key string, v bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Keys[key]
	if l == nil {
		return false
	}
	l.Revoked = v
	if v {
		s.note("revoked " + key)
	} else {
		s.note("unrevoked " + key)
	}
	s.save()
	return true
}

func (s *Store) Rebind(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Keys[key]
	if l == nil {
		return false
	}
	l.HwidHash = ""
	l.HwidRaw = ""
	s.note("binding cleared " + key)
	s.save()
	return true
}

func (s *Store) SetExpiry(key string, days int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Keys[key]
	if l == nil {
		return false
	}
	l.ExpiresAt = nowUnix() + int64(days)*86400
	s.note("expiry reset " + key + " days=" + itoa(days))
	s.save()
	return true
}

func (s *Store) Delete(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Keys[key]; !ok {
		return false
	}
	delete(s.Keys, key)
	s.note("deleted " + key)
	s.save()
	return true
}

func (s *Store) List() []*License {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*License, 0, len(s.Keys))
	for _, l := range s.Keys {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (s *Store) Stats() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]int{"total": len(s.Keys), "revoked": 0, "bound": 0, "expired": 0}
	now := nowUnix()
	for _, l := range s.Keys {
		if l.Revoked {
			m["revoked"]++
		}
		if l.HwidHash != "" {
			m["bound"]++
		}
		if l.ExpiresAt < now {
			m["expired"]++
		}
	}
	return m
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

func canonKey(k string) string { return strings.ToUpper(strings.TrimSpace(k)) }
