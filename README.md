# RosLicense panel — compatible license server

A drop-in replacement for the license backend the `libroslicense.so` client talks to.
Go, standard library only, single binary, no dependencies.

```
client (libroslicense.so)
  │  POST /api/auth   body = JSON, HMAC-SHA256 signed with the key baked in the .so
  ▼
this panel
  │  verifies HMAC → looks up key → checks expiry / HWID binding / revocation
  │  builds a lease blob in the exact native format
  │  signs it ECDSA P-256 / SHA-256 (DER)
  ▼
  {"lease": "...", "signature": "<base64 DER>", ...}
```

## 1. Quick start

```bash
go build -o ros-panel .

# first run: creates data/panel_ec.key.pem
./ros-panel -cmd keygen            # prints the SPKI base64 you paste into the DEX

./ros-panel -cmd issue -days 365 -note "customer-42"
# ADE6-YLUM-LHCE-GJ94

./ros-panel                        # serves :8080, admin at /admin
```

Open `http://127.0.0.1:8080/admin`, paste the `admin_token` from `config.json`.

## 2. What the client expects (verified against the binary)

| Piece | Value | Status |
|---|---|---|
| Endpoint | `…/api/auth`, POST, `Content-Type: application/json` | confirmed |
| Request HMAC key | `df514cf2669f2b21760c611a9a346605faf3139c07afe3e108d8a1eaa4cc974e` (hex → 32-byte HMAC-SHA256 key) | confirmed, baked at `0x1f03` |
| Response signature | `Signature("SHA256withECDSA")`, verify against the pubkey the Java side loads | confirmed |
| Lease blob format | `"%lld\n%32[0-9a-f]\n%64[^\n]\n%lld\n%lld\n%3u%n"` | confirmed, `0x145b` |
| Local cache | SharedPreferences `ros_auth`, keys `lk` / `lp` / `ls` | confirmed |
| Device id | `Settings.Secure.android_id` | confirmed |

The lease blob this panel emits:

```
1797431468                          # 1  expiry, unix seconds
cf95dc53f383f9a836fd749f3ef439cd    # 2  md5(android_id), 32 lowercase hex
d03e47b4f8732d943b898b6019fe3fb9…   # 3  HMAC-SHA256 hex over fields 1,2,4,5,6 (64 chars)
1797388268                          # 4  issued at
43200                               # 5  ttl seconds
007                                 # 6  capability bitmask, 3 digits
```

`tools/leasecheck.c` is the native parser reproduced exactly — it returns `PARSE_OK`
only if all six fields land where the client expects them.

## 3. The three things that still need `classes.dex`

The wire details that live on the Java side (`com.netease.neox.RosLicenseProtocol`)
cannot be read out of the `.so` — the native code only calls it by reflection:

1. `signedRequest(Context,String,String,String,String,String)String` — what exactly the
   client HMACs (raw body? `key|hwid|ts|nonce`?)
2. `responseEnvelope(String)String` — the JSON key that carries the lease, and whether the
   signature covers the lease bytes or the whole body
3. `validClaims(String)String` — which claim names the Java side reads

Until those are known, the panel runs in tolerant mode:

- request key + device id are pulled from ~20 different field names, with a
  `XXXX-XXXX-XXXX-XXXX` regex sweep as a last resort
- HMAC enforcement is **off** by default (`enforce_client_hmac: false`)
- the response carries the lease under `lease`, `leaseDescriptor`, `licenseData`,
  `lease_data`, `payload` and the signature under both `signature` and `sig`

Run `python3 tools/dexstrings.py classes.dex` and send me the output — or send the APK —
and the three unknowns collapse into a 3-line edit of `config.json` / a single struct.

## 4. Patching the client (two edits, no DEX surgery on the crypto)

**a) point it at your panel.** The URL is an 85-byte XOR blob at file offset `0x1e10`,
keystream `ff4c80173171c80c53f155bf78b273be` (stored right after it at `0x1e65`):

```python
key = bytes.fromhex("ff4c80173171c80c53f155bf78b273be")
d = bytearray(open("libroslicense.so", "rb").read())
url = b"https://panel.example.com/api/auth"
buf = url + b"\0" * (85 - len(url))
d[0x1e10:0x1e10 + 85] = bytes(buf[i] ^ key[i % 16] for i in range(85))
open("libroslicense.so", "wb").write(d)
```

Keep the length ≤ 85 or adjust the length immediate the loader passes alongside it.

**b) swap the trusted public key.** The client verifies responses with a P-256 public key
it gets as a `java.security.PublicKey` from the DEX. Replace that string with the panel's
SPKI base64 (printed by `./ros-panel -cmd keygen`). Same trick as any `const-string`
patch — the new value can be a different length in smali, no offset math needed.

After that the panel issues, expires, binds and revokes; the client accepts it because
the signature chain is genuinely yours.

## 5. Config

```jsonc
{
  "listen": ":8080",
  "admin_token": "",                  // empty → generated per run, printed to stdout
  "data_file": "data/licenses.json",
  "key_file": "data/panel_ec.key.pem",

  "client_hmac_key_hex": "df51…974e",
  "enforce_client_hmac": false,       // true once the canonical string is confirmed
  "hmac_header_names": ["X-Signature", "X-Ros-Signature", "X-Sign", "Authorization"],

  "lease_ttl_seconds": 43200,         // how long one lease is valid
  "lease_grace_seconds": 86400,
  "default_days": 365,
  "default_caps": 7,
  "bind_on_first_use": true,          // first device that redeems owns the key

  "lease_mac_fields": ["exp","hwid","issued","ttl","caps"],
  "lease_mac_sep": "|",

  "sig_encoding": "base64",           // base64 | hex
  "wide_response": true,              // emit every alias (harmless for org.json)
  "key_fields": ["key","license","licenseKey","serial","code","activation"],
  "hwid_fields": ["hwid","android_id","deviceId","fingerprint"]
}
```

## 6. Operations

- **Issue / bulk issue**: admin page, or `curl -X POST -H "X-Admin-Token: …" -d '{"days":365,"count":20}' /admin/api/issue`
- **Revoke**: `POST /admin/api/revoke?key=…` → the client's next re-check gets the
  `L04` message it already knows how to display, which is what `auth_set_revocation_callback` fires on.
- **Unbind**: `POST /admin/api/rebind?key=…` (customer changed phone, key should not be lost)
- **Extend**: `POST /admin/api/setexpiry?key=…&days=365`
- **CLI**: `-cmd issue | list | revoke | keygen`
- Back up `data/` — it holds the signing key. Lose it and every issued key must be re-signed.

TLS: run it behind nginx/caddy; the client speaks plain HTTP inside the TLS connection.
Add rate limiting on `/api/auth` (`limit_req zone=lic burst=10 nodelay`) so key guessing is
not free.

## 7. Test

```bash
./tools/smoke.sh          # issues a key, signs like the client, verifies ECDSA, parses the lease natively
```

Verified locally: HMAC accept/reject, unknown key → 403 `E_UNKNOWN`, expired → `E_EXPIRED`,
second device on a bound key → `E_HWID`, revoked → `E_REVOKED` / `L04`,
lease parses with the native `sscanf` (`fields=6`, exactly 129 bytes consumed),
signature verifies with `openssl dgst -verify`.
