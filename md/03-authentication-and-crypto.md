# 03 — Authentication & Cryptography

`rmod_console::auth` provides reusable authentication and secret-protection primitives designed for internal web consoles.

---

## 1. Hardened Cookies (`auth::cookie`)

| Function | Behavior & Security Invariants |
| :--- | :--- |
| `cookie_name(is_dev, dev_name, https_name)` | Selects plain cookie name on local HTTP dev (`is_dev == true`) and `__Host-` prefix on production HTTPS (`is_dev == false`). |
| `try_build_set_cookie(name, value, max_age_secs, is_dev)` | Strictly validates `name` (RFC 9110 token) and `value` (RFC 6265 `cookie-octet`s — rejecting `;`, `\r`, `\n`, whitespace, `"`, `,`, `\`), returning `Result<String, String>`. Forces `; Secure` whenever `!is_dev` OR `name` starts with `__Host-` / `__Secure-`. |
| `build_set_cookie(name, value, max_age_secs, is_dev)` | Sanitizing builder (strips forbidden RFC 6265 bytes so attribute/CRLF injection is impossible; forces `; Secure` for `__Host-`/`__Secure-`). |
| `build_clear_cookie(name, is_dev)` | Emits `Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT` + `Path=/; HttpOnly; SameSite=Lax` (+ `; Secure` as required). |
| `extract_cookie(headers, target)` | RFC 9110 multi-`Cookie`-header aware. Splits on raw bytes so an unrelated non-ASCII cookie on a parent domain never causes the operator session cookie to be dropped. |

---

## 2. AES-256-GCM Secret Vault (`auth::vault`)

Used to encrypt console-at-rest secrets (e.g., remote database passwords, bot tokens) before storing them in PostgreSQL.

- **Format:** `enc:v1:<standard-base64(nonce || ciphertext || gcm_tag)>`
- **Key Derivation:** `HMAC-SHA256(key = vault_secret.trim(), msg = domain_sep)` -> 32-byte AES-256-GCM key.
- **Secrets Stored by `v1.0.0`:** That release derived the key as `SHA-256(domain_sep || vault_secret)` under the same `enc:v1:` prefix. `decrypt_vault_with_key` still reads them; new secrets always use the HMAC key, so `v1.0.0` cannot read them after a rollback.
- **Mandatory Startup Guard:** Call `validate_distinct_secrets(&jwt_secret, &vault_secret_key)?` during boot to enforce both secrets are `>= 32` chars and distinct.
- **Minimum Key Strength Enforced on Every Call:** Both `encrypt_vault_with_key` and `decrypt_vault_with_key` reject `vault_secret.trim().len() < 32` **before** inspecting plaintext/ciphertext (eliminating zero-entropy key derivation bugs).
- **Empty Values:** `encrypt_vault_with_key(sep, "", valid_key)` returns `Ok("")` and `decrypt_vault_with_key(sep, "", valid_key)` returns `Ok("")`. Callers requiring a non-empty secret (such as a mandatory bot token) MUST explicitly check `.is_empty()`.
- **Random Secret Generation:** `generate_hex_secret(32)` returns a 64-character CSPRNG lowercase hex string.

```rust
const MY_VAULT_SEP: &str = "myapp-console-vault-v1:";

let enc = rmod_console::auth::vault::encrypt_vault_with_key(MY_VAULT_SEP, &raw_pw, &vault_key)?;
let dec = rmod_console::auth::vault::decrypt_vault_with_key(MY_VAULT_SEP, &enc, &vault_key)?;
```

---

## 3. Numeric OTP & Constant-Time HMAC Verification (`auth::otp`)

- `generate_numeric_otp(digits: u32) -> String`: CSPRNG digits (`digits` clamped to `4..=12`).
- `generate_challenge_token() -> String`: 32-byte CSPRNG URL-safe base64 token.
- `try_hash_otp(domain_sep, secret, challenge_token, code) -> Result<String, String>`: Enforces `secret.trim().len() >= 16` and non-empty inputs; computes `HMAC-SHA256(key, len_be64(challenge_token) || challenge_token || ":" || code.trim())` where `key = HMAC-SHA256(secret.trim(), domain_sep)`.
- `hash_otp(...) -> String`: Infallible legacy wrapper with identical length-prefixed MAC construction.
- `verify_otp_hash(domain_sep, secret, challenge_token, code, stored_hex) -> bool`: Constant-time verification via `hmac::Mac::verify_slice`. Fails closed (`false`) if `secret.trim().len() < 16`, `challenge_token.is_empty()`, or `code.trim().is_empty()`.

> **Never store plaintext OTP codes in PostgreSQL.** Store only `otp_hash`, and enforce atomic attempt counting in SQL (`UPDATE ... SET attempts = attempts + 1 WHERE challenge_token = $1 AND attempts < $max AND verified_at IS NULL AND expires_at > NOW() RETURNING *`).

---

## 4. Google OAuth 2.0 PKCE + RS256 JWKS (`auth::oauth_google`, feature `oauth-google`)

### End-to-End Flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Console (rmod-console)
    participant G as Google OAuth / JWKS

    B->>C: GET /oauth/google/start?next=/overview
    C->>C: start_google_oauth_with_next() -> (auth_url, AES-GCM cookie)
    C-->>B: 302 auth_url + Set-Cookie (__Host-oauth, 5m)
    B->>G: Authenticate Google / Workspace user
    G-->>B: 302 /oauth/google/callback?code=...&state=...
    B->>C: GET /oauth/google/callback + Cookie
    C->>C: verify_callback_and_exchange(cfg, cookie, state, code)
    Note over C: 1. Decrypt AES-GCM state cookie & check expiry<br/>2. Constant-time state comparison<br/>3. POST /token with PKCE code_verifier (<=256 KB)<br/>4. Singleflight Moka-cached RS256 JWKS (>=2048-bit, use=sig)<br/>5. Verify iss, aud, exp, nbf, constant-time nonce, email_verified
    C-->>B: Clear oauth cookie + issue session or 2FA step
```

### API Reference
- `GoogleOAuthConfig<'a>`: `{ client_id, client_secret, callback_url, cookie_secret, cookie_domain_sep, state_ttl_secs }`. Implements custom `Debug` redacting `client_secret` and `cookie_secret`.
  - Requires `cookie_secret.trim().len() >= 32` and a valid `http`/`https` `callback_url`.
- `start_google_oauth(cfg)` / `start_google_oauth_with_next(cfg, next_path)`: Returns `Result<(auth_url, encrypted_cookie_value), String>`. `next_path` is sanitized against Open Redirects and loops (`["/login", "/logout", "/oauth"]`).
- **`verify_callback_and_exchange(cfg, cookie_val, callback_state, code)` (Recommended):** Atomically decrypts the state cookie, verifies `callback_state` in constant time (`subtle::ConstantTimeEq`), exchanges `code` + PKCE `code_verifier`, verifies the RS256 `id_token`, and returns `Result<(VerifiedGoogleAccount, OAuthStatePayload), String>`.
- `VerifiedGoogleAccount`:
  - `sub: String` — Immutable Google subject identifier.
  - `email: String` — Lowercased, verified email (`email_verified == true` enforced).
  - `name: String` — Display name.
  - `hd: Option<String>` — Google Workspace hosted domain (e.g., `Some("treasury.id")`, `None` for consumer `@gmail.com`).
- **JWKS Hardening:** Normal reads use Moka `try_get_with` (singleflight, 1h TTL); forced unknown-`kid` refreshes are serialized behind a `tokio::sync::Mutex` with a 30-second cooldown to prevent outbound amplification. HTTP JSON reads are capped at `256 KB`.

---

## 5. Self-Hosted Mattermost Bot DM 2FA (`auth::mattermost`, feature `twofa-mattermost`)

```rust
rmod_console::auth::mattermost::send_mattermost_dm(
    "https://chat.internal",
    &bot_token,
    "@andy", // supports "@username", "email@domain", raw "username", or 26-char Mattermost user ID
    "Your verification code is **123456** (expires in 60s).",
).await?;
```

- Validates `raw_url` via `validate_http_url_ssrf` AND rejects query parameters or fragments (`?` / `#`) to prevent path/token smuggling.
- Uses RFC 3986 path-segment percent encoding (preserving `.`, `-`, `_`, `~` so usernames like `john.doe` don't trigger WAF `%2E` blocks) while rejecting `.`, `..`, `/`, `\`, and empty `@` handles.
- Caches `/api/v4/users/me` bot user ID in a Moka cache (`max_capacity = 256`, TTL 5 minutes) keyed by `(base_url, sha256(token))`.
- Caps every HTTP JSON response at `256 KB` and rejects empty `id` fields.

---

## 6. RFC 6238 Authenticator TOTP (`auth::totp`, feature `totp`)

Standard 6-digit, 30-second period, HMAC-SHA1 TOTP compatible with Google Authenticator, 1Password, and Authy.

| Function | Purpose |
| :--- | :--- |
| `generate_totp_secret() -> String` | 160-bit CSPRNG secret encoded as unpadded RFC 4648 Base32. |
| `try_build_otpauth_uri(issuer, account, secret_b32)` | Validates Base32 secret and builds `otpauth://totp/...` URI (rejects `&`/`#` injection). |
| `build_otpauth_uri(issuer, account, secret_b32)` | Infallible variant stripping any non-Base32 characters from `secret_b32`. |
| `render_qr_svg(otpauth_uri) -> Result<String, String>` | Renders inline accessible `<svg role="img" aria-label="Authenticator setup QR code" ...>` (`min 220x220`). |
| `verify_totp_step(secret_b32, raw_code, now_unix) -> Option<u64>` | Constant-time (`subtle::ConstantTimeEq`) verification across `[step-1, step, step+1]`, returning the matched counter `step`. **Use this in multi-replica deployments** and persist `last_totp_step` atomically in PostgreSQL (`WHERE last_totp_step < $step`). |
| `verify_totp_for_user(user_uid, secret_b32, raw_code, now_unix) -> bool` | Single-replica convenience wrapper adding lock-free atomic monotonic replay protection (`AtomicU64::try_update` per `user_uid` in a bounded Moka cache — rejects both exact-step replays and older-step replays per RFC 6238 §5.2). |
