package main

import (
	"encoding/json"
	"os"
	"strings"
)

type Config struct {
	Listen       string `json:"listen"`
	PublicURL    string `json:"public_url"`
	AdminToken   string `json:"admin_token"`
	DataFile     string `json:"data_file"`
	KeyFile      string `json:"key_file"`
	RequiredPath string `json:"required_path"` // "" = accept any path, else only this one

	// HMAC key the client uses (hex, 64 chars). Verified when enforce_client_hmac=true.
	ClientHMACKeyHex    string   `json:"client_hmac_key_hex"`
	EnforceClientHMAC   bool     `json:"enforce_client_hmac"`
	HMACHeaderNames     []string `json:"hmac_header_names"`
	HMACIncludeBodyOnly bool     `json:"hmac_include_body_only"`

	// Lease policy
	LeaseTTLSeconds   int64 `json:"lease_ttl_seconds"`
	LeaseGraceSeconds int64 `json:"lease_grace_seconds"`
	DefaultDays       int   `json:"default_days"`
	BindOnFirstUse    bool  `json:"bind_on_first_use"`
	DefaultCaps       int   `json:"default_caps"`

	// Lease MAC (field 3 of the descriptor) -- symmetric, keyed with client_hmac_key
	LeaseMACFields []string `json:"lease_mac_fields"` // subset of exp,hwid,issued,ttl,caps
	LeaseMACSep    string   `json:"lease_mac_sep"`

	// Response shape
	SigEncoding   string   `json:"sig_encoding"`   // base64 | hex
	SigOver       string   `json:"sig_over"`       // lease | json
	WideResponse  bool     `json:"wide_response"`  // emit aliases for every known field name
	FieldAliases  []string `json:"field_aliases"`  // extra keys that carry the lease body
	KeyFields     []string `json:"key_fields"`     // request field names to look for the license key
	HwidFields    []string `json:"hwid_fields"`    // request field names to look for the device id / hash
	TrimKeyDashes bool     `json:"trim_key_dashes"`
}

func defaults() Config {
	return Config{
		Listen:              ":8080",
		DataFile:            "data/licenses.json",
		KeyFile:             "data/panel_ec.key.pem",
		ClientHMACKeyHex:    "df514cf2669f2b21760c611a9a346605faf3139c07afe3e108d8a1eaa4cc974e",
		EnforceClientHMAC:   false,
		HMACHeaderNames:     []string{"X-Signature", "X-Ros-Signature", "X-Sign", "Authorization"},
		HMACIncludeBodyOnly: true,
		LeaseTTLSeconds:     43200,
		LeaseGraceSeconds:   86400,
		DefaultDays:         365,
		BindOnFirstUse:      true,
		DefaultCaps:         7,
		LeaseMACFields:      []string{"exp", "hwid", "issued", "ttl", "caps"},
		LeaseMACSep:         "|",
		SigEncoding:         "base64",
		SigOver:             "lease",
		WideResponse:        true,
		FieldAliases:        []string{"leaseDescriptor", "licenseData", "lease_data", "payload"},
		KeyFields:           []string{"key", "license", "licenseKey", "license_key", "serial", "code", "activation", "activationKey", "lk"},
		HwidFields:          []string{"hwid", "android_id", "androidId", "device", "deviceId", "device_id", "fingerprint", "did"},
		TrimKeyDashes:       false,
	}
}

func loadConfig(path string) (Config, error) {
	c := defaults()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.DataFile == "" {
		c.DataFile = "data/licenses.json"
	}
	if c.KeyFile == "" {
		c.KeyFile = "data/panel_ec.key.pem"
	}
	if c.LeaseMACSep == "" {
		c.LeaseMACSep = "|"
	}
	if c.SigEncoding == "" {
		c.SigEncoding = "base64"
	}
	if c.SigOver == "" {
		c.SigOver = "lease"
	}
	if c.LeaseTTLSeconds <= 0 {
		c.LeaseTTLSeconds = 43200
	}
	if c.DefaultDays <= 0 {
		c.DefaultDays = 365
	}
	return c, nil
}

func normKey(k string, trimDashes bool) string {
	k = strings.ToUpper(strings.TrimSpace(k))
	if trimDashes {
		return strings.ReplaceAll(k, "-", "")
	}
	return k
}
