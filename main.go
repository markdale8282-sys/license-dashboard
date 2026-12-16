package main

import (
	"crypto/ecdsa"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

type ecdsaPriv struct {
	priv    *ecdsa.PrivateKey
	hmacKey []byte
}

func main() {
	var (
		cfgPath = flag.String("config", "config.json", "path to config.json")
		cmd     = flag.String("cmd", "serve", "serve | keygen | issue | list | revoke")
		days    = flag.Int("days", 0, "issue: license lifetime in days")
		caps    = flag.Int("caps", 0, "issue: capability bitmask")
		note    = flag.String("note", "", "issue: note")
		keyArg  = flag.String("key", "", "issue/revoke: license key")
		count   = flag.Int("count", 1, "issue: how many keys")
	)
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	priv, err := loadOrCreateKey(cfg.KeyFile)
	if err != nil {
		log.Fatalf("panel key: %v", err)
	}
	hm := clientKeyBytes(cfg)
	if hm == nil {
		log.Fatalf("client_hmac_key_hex invalid")
	}
	if cfg.AdminToken == "" {
		cfg.AdminToken = randomToken(24)
		log.Printf("no admin_token in config, generated one for this run: %s", cfg.AdminToken)
	}

	store, err := openStore(cfg.DataFile)
	if err != nil {
		log.Fatalf("store: %v", err)
	}

	switch *cmd {
	case "keygen":
		b64, _ := spkiBase64(priv)
		pem, _ := spkiPEM(priv)
		fmt.Println("--- paste this into the DEX (String used with KeyFactory.generatePublic) ---")
		fmt.Println(b64)
		fmt.Println()
		fmt.Println("--- public key PEM ---")
		fmt.Print(pem)
		return

	case "issue":
		d := *days
		if d == 0 {
			d = cfg.DefaultDays
		}
		c := *caps
		if c == 0 {
			c = cfg.DefaultCaps
		}
		for i := 0; i < *count; i++ {
			k := ""
			if i == 0 {
				k = canonKey(*keyArg)
			}
			l, err := store.Create(d, c, *note, k)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s  expires=%d caps=%d\n", l.Key, l.ExpiresAt, l.Caps)
		}
		return

	case "list":
		for _, l := range store.List() {
			fmt.Printf("%s exp=%d caps=%d revoked=%v bound=%s seen=%d\n",
				l.Key, l.ExpiresAt, l.Caps, l.Revoked, l.HwidHash, l.SeenCount)
		}
		return

	case "revoke":
		if !store.SetRevoked(canonKey(*keyArg), true) {
			log.Fatal("no such key")
		}
		fmt.Println("revoked", canonKey(*keyArg))
		return
	}

	srv := &Server{cfg: cfg, store: store, key: &ecdsaPriv{priv: priv, hmacKey: hm}}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth", srv.handleAuth)
	mux.HandleFunc("/api/license", srv.handleAuth)
	mux.HandleFunc("/api/verify", srv.handleAuth)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(adminHTML))
	})
	mux.HandleFunc("/admin/api/", srv.adminGate(srv.handleAdminAPI))

	addr := cfg.Listen
	fmt.Printf("ros license panel listening on %s\n", addr)
	fmt.Printf("auth endpoint: POST http://%s/api/auth\n", addr)
	fmt.Printf("admin:         http://%s/admin   (token: %s)\n", addr, cfg.AdminToken)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

var _ = os.Getenv
