package main

import (
	"fmt"
	"strings"
	"time"
)

// Lease descriptor layout, matched to the native parser:
//
//	sscanf(buf, "%lld\n%32[0-9a-f]\n%64[^\n]\n%lld\n%lld\n%3u%n", ...)
//
// 1 exp     int64   lease expiry, unix seconds
// 2 hwid    32 hex  device fingerprint (md5 of the id the client sent), lowercase
// 3 mac     64 chars hmac-sha256 hex over the configured fields -> offline tamper check
// 4 issued  int64   issued at, unix seconds
// 5 ttl     int64   lease lifetime seconds (client uses this to schedule re-check)
// 6 caps    <=3 digit capability bitmask
func buildLease(cfg Config, key []byte, exp int64, hwid32 string, issued int64, ttl int64, caps int) (string, error) {
	if len(hwid32) != 32 || strings.ToLower(hwid32) != hwid32 {
		return "", fmt.Errorf("hwid hash must be 32 lowercase hex chars, got %q", hwid32)
	}
	if caps < 0 || caps > 999 {
		return "", fmt.Errorf("caps must be 0..999, got %d", caps)
	}
	macIn := leaseMACInput(cfg, exp, hwid32, issued, ttl, caps)
	mac := hmacHex(key, []byte(macIn))
	if len(mac) != 64 {
		return "", fmt.Errorf("mac length %d", len(mac))
	}
	return fmt.Sprintf("%d\n%s\n%s\n%d\n%d\n%03d", exp, hwid32, mac, issued, ttl, caps), nil
}

func leaseMACInput(cfg Config, exp int64, hwid32 string, issued, ttl int64, caps int) string {
	fields := cfg.LeaseMACFields
	if len(fields) == 0 {
		fields = []string{"exp", "hwid", "issued", "ttl", "caps"}
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		switch strings.ToLower(f) {
		case "exp":
			parts = append(parts, fmt.Sprintf("%d", exp))
		case "hwid":
			parts = append(parts, hwid32)
		case "issued":
			parts = append(parts, fmt.Sprintf("%d", issued))
		case "ttl":
			parts = append(parts, fmt.Sprintf("%d", ttl))
		case "caps":
			parts = append(parts, fmt.Sprintf("%d", caps))
		}
	}
	return strings.Join(parts, cfg.LeaseMACSep)
}

func nowUnix() int64 { return time.Now().Unix() }
