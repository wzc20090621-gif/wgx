# Security Policy

## Security Boundaries & Hardening

WGX is designed around strict separation between public rendezvous exposure and local administration:

1. **Loopback-Only Administration**
   - Server (`127.0.0.1:19090`) and Client (`127.0.0.1:19091`) management Web UIs bind strictly to localhost loopback by default and enforce random authentication tokens + CSRF protection on state-changing requests.
2. **TLS Verification & SPKI Pinning**
   - Self-signed mode avoids installing user root CAs on Windows or Android by embedding SHA-256 SubjectPublicKeyInfo (SPKI) pins directly in `wgx://v1/` pairing strings and checking them in `VerifyConnection` / custom `X509TrustManager`.
   - When switching to CA-issued or ACME certificates, standard OS trust chains + strict SNI verification apply automatically.
3. **Rendezvous Oracle Resistance**
   - Unauthenticated `GET /` requests and invalid/replayed/rate-limited `POST /` requests return an identical HTTP `200 OK` HTML skeleton with empty `data-node=""`, `data-epoch="0"`, and `data-retry="0"`, preventing attackers from distinguishing bad keys, replay windows, or peer states.
4. **Private Key & Secret Redaction**
   - Pairing URIs (`wgx://v1/...`) contain device private keys and optional PSKs; treat exported QR codes and strings as sensitive credentials and rotate/hide peer keys via the Server Web UI after provisioning.
   - Exported client diagnostic bundles (`GET /api/diagnostics`) automatically strip private keys, PSKs, and UI tokens.

## Reporting a Vulnerability

Please **do not** disclose security issues in public issues or pull requests while unpatched.
Open a private security advisory via GitHub Security Advisories on this repository with reproduction steps, affected component (`wgx-server`, `wgx-client`, `wgx-tray`, or `dev.wgx.android`), and impact details.
