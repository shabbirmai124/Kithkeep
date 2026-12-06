# Kithkeep

**A private place to prepare what your loved ones may need, when they need it.**

Kithkeep is a local-first digital legacy vault prototype. It demonstrates client-side encryption, threshold guardian recovery, encrypted backups, and a check-in reminder in a polished, responsive web app. This repository is intentionally dependency-light: it runs on Node.js and browser APIs without a third-party runtime package.

> **Stage:** private prototype. It is not yet a hosted service or a safe place for irreplaceable files, financial credentials, seed phrases, or legal originals. Read [SECURITY.md](SECURITY.md) before using it with sensitive data.

## Start here

Requirements: Node.js 20.6 or later and a current browser.

```sh
npm run dev
```

Open [http://localhost:3001](http://localhost:3001). The server binds to `127.0.0.1`, serves only the app's public assets, and keeps API/OAuth secrets out of static responses. Web Crypto requires localhost or HTTPS; opening `index.html` directly is not supported.

Run the automated checks:

```sh
npm test
npm run check
```

No account or network service is needed. Use a unique passphrase with at least 12 characters. Export an encrypted backup and test guardian recovery before evaluating the experience.

## What works today

- First-run vault setup and passphrase unlock. A random 256-bit vault key is wrapped with AES-256-GCM; the wrapping key is derived with PBKDF2-HMAC-SHA-256 at 600,000 iterations and a random per-vault salt.
- Optional Google OpenID Connect sign-in using an authorization-code flow with PKCE, state, nonce, verified email claims, short-lived in-memory sessions, and HttpOnly SameSite cookies. No Google access or refresh token is retained.
- File encryption and decryption in the browser with AES-GCM and a fresh 96-bit nonce per encryption. Filenames, MIME types, sizes, and timestamps are encrypted as metadata.
- Private encrypted notes with the same AES-GCM protection as file contents.
- Vault search and sorting operate on decrypted metadata in memory only. Check-in reminders can be set to 7, 14, 30, 60, 90, or 180 days.
- Encrypted local persistence in IndexedDB. The app limits files to 25 MB each and 100 MB total in this prototype.
- Three guardian shares using a 2-of-3 Shamir scheme. Guardian details and shares are encrypted under the vault key. Share files are only downloaded on the user's device; the user must deliver them separately.
- Recovery from two shares, including passphrase reset after recovery.
- Export and restore of a JSON backup containing the encrypted vault descriptor and encrypted file records.
- A safety checkup that tracks whether guardians, a recent backup, a successful recovery rehearsal, and a current check-in are in place.
- Inactivity auto-lock with 5, 10, 15, or 30 minute choices. The app drops its active key reference and decrypted in-memory item list when it locks.
- Manual check-in reminder, mobile-responsive dashboard, vault management, and clear local-storage messaging.
- Security headers and a restrictive Content Security Policy on the local development server.

## Google sign-in setup

Google sign-in is optional and stays disabled until you configure your own OAuth client. For local testing:

1. Create a **Web application** OAuth client in Google Cloud Console. Add `http://localhost:3001/auth/google/callback` as an authorized redirect URI.
2. Copy `.env.example` to `.env`. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `APP_BASE_URL=http://localhost:3001`. Keep `.env` private; it is ignored by Git and the server refuses to serve it as a static file.
3. Restart `npm run dev` and open `http://localhost:3001` (use the same host in the browser and configured app URL).
4. Use Google’s test-user configuration while the OAuth consent screen is in testing. Production use requires a verified domain, HTTPS redirect URI, consent-screen review where applicable, a privacy policy, and Google OAuth policy compliance.

The app asks only for `openid email profile`. Google manages the user’s Google password and account recovery. Kithkeep does not receive that password. The local server verifies the signed Google ID token, then creates a 12-hour session cookie. Sessions and login attempts are held in memory, so restarting the server signs users out. The project has no account database or production session store yet.

Google account recovery and vault-key recovery are different:

- If a user cannot access their Google account, use [Google Account Recovery](https://accounts.google.com/signin/recovery).
- If a user can sign in but has forgotten their Kithkeep vault passphrase, they need two guardian shares plus their encrypted Kithkeep backup. Google cannot reset or decrypt the vault key.

Before deploying beyond localhost, use HTTPS, set `APP_BASE_URL` to the exact production origin, add the exact production callback URL in Google Cloud, rotate production secrets into a managed secret store, use a persistent server-side session store, and review account binding, session revocation, CSRF protection, rate limits, logging, and abuse handling. Do not deploy this loopback server as a public service.

## How the data flows

```mermaid
flowchart LR
  P[Passphrase] --> D[PBKDF2 key derivation]
  D --> W[Wrap random vault key]
  W --> L[Local vault descriptor]
  K[Random vault key] --> E[Encrypt files and metadata]
  E --> I[Browser IndexedDB]
  K --> S[2-of-3 guardian shares]
  S --> G[User distributes share files]
  I --> B[Encrypted backup export]
  G --> R[Local guardian recovery]
  B --> R
```

The local server serves the app assets and optional Google sign-in endpoints, but never receives vault data. The design is zero-knowledge with respect to vault contents because this prototype has no storage backend. That privacy property must be re-established and reviewed before introducing analytics, remote storage, billing, or support tooling.

## Project map

| Path | Purpose |
| --- | --- |
| `index.html`, `styles.css` | Responsive app shell and visual system |
| `app.js` | Views, local vault, guardian setup, backup and recovery flows |
| `crypto.js` | Web Crypto primitives and 2-of-3 share implementation |
| `safety.js` | Recovery readiness checklist and safety view |
| `session-lock.js` | Inactivity timer that locks the in-memory vault session |
| `server.mjs` | Loopback-only asset server and optional Google sign-in endpoints |
| `.env.example` | Template for optional Google OAuth configuration |
| `test/crypto.test.js` | Automated checks for wrapping, encryption, tampering, and shares |
| `test/product.test.js` | Readiness-score and inactivity-lock checks |
| `SECURITY.md` | Threat boundaries and responsible use |
| `ROADMAP.md` | Steps from prototype to a reviewable paid product |

## Improvement plan

The most valuable next step is not more surface area; it is reducing the risk of losing a user's only copy of their data. The roadmap is ordered around trust, evidence, and a credible path to revenue:

1. **Get an independent cryptography review.** Replace or validate the in-repository Shamir implementation with a maintained, reviewed package or a narrowly scoped audited module. Add published test vectors, fuzz tests, and independent review before calling recovery production-safe.
2. **Prove backup and recovery.** Add browser-driven tests for setup, lock/unlock, encrypted upload/download, restore on a fresh profile, threshold recovery, wrong shares, and passphrase reset. Test current Chrome, Edge, Firefox, Safari, and mobile browsers.
3. **Make account access production-ready without changing the trust model.** The current Google sign-in is a local scaffold. Add durable revocable sessions, account lifecycle and deletion, rate limits, CSRF protections, audit events, and key rotation procedures. Keep account access separate from vault-key recovery, and never use a client-supplied user ID or plan flag as authorization.
4. **Add remote encrypted storage.** Add object storage with short-lived presigned URLs, strict per-user ownership checks, content-length limits, quotas, deletion, and lifecycle policies. Encrypt before upload; keep object names and metadata non-identifying. Test upload failure, resume, deletion, and restore.
5. **Build a safe heartbeat state machine.** Add configurable check-in intervals, multiple escalating reminders, a generous grace period, cancellation, and idempotent scheduled jobs. Require multiple confirmations and human review before any release. A missed check-in alone must never be treated as proof of death or incapacity.
6. **Add guardian verification and delivery.** Verify contact channels, let users revoke and rotate shares, notify guardians without sending vault keys, and provide a carefully tested recovery ceremony. Protect against forged release requests, compromised email, coercion, and stale shares.
7. **Validate the business before billing.** Interview families, estate attorneys, and financial advisers. Test whether the problem and trust model resonate before committing to pricing. Then select a supported merchant and jurisdiction, implement verified webhooks, entitlement checks, cancellation, tax/refund handling, and a non-payment local export path.
8. **Prepare a responsible launch.** Obtain jurisdiction-specific privacy, consumer, tax, and estate-law review; publish honest privacy and retention documents; set up incident response, support, backups, monitoring without sensitive metadata, accessibility checks, and a security disclosure process.

For concrete acceptance criteria and dependencies, see [ROADMAP.md](ROADMAP.md).

## Product and revenue direction

The business hypothesis is that people will pay for confidence that important documents and instructions can reach trusted people later. Validate that hypothesis through interviews and a small, consent-based pilot. Possible later tiers can distinguish personal storage, additional guardians, and professional workflows, but prices and legal promises should follow customer research and actual operating costs.

This prototype has **no checkout, subscription enforcement, cloud storage, email/SMS delivery, durable account database, or automatic release**. Google OAuth is an optional local-server sign-in scaffold and does not make the file vault hosted or synced. Those missing pieces are intentionally not represented as working features. A credible portfolio story is the implemented local cryptographic workflow plus documented threat boundaries, tests, and the staged engineering plan—not a claim of being production-ready or unhackable.

## Development notes

- No third-party runtime packages are currently required.
- The app stores the wrapped vault key in `localStorage`; encrypted file records live in IndexedDB.
- Clearing browser data can destroy the only local copy. Keep and periodically test the encrypted backup.
- Guardian shares are sensitive. Give each person only their own share and keep all shares apart.
- A passphrase cannot be reset by email. Recovery requires a compatible backup and enough guardian shares.
- A production app should not ship unreviewed cryptographic code or make automatic inheritance decisions.
- In-memory Google sessions are a local integration scaffold, not a production session system.
- The safety score is a reminder checklist, not a security certification. Backup recency records when a backup export was generated; users still need to keep it and verify they can restore it.
- Automatic lock is a best-effort app lock. It cannot clear operating-system caches or protect a compromised browser while the vault is open.

## License

No license has been selected. Add one before accepting external contributions or distributing the source.

## Project contact

Maintainer: **Md Shabbir Mia** · [shabbirmia520@gmail.com](mailto:shabbirmia520@gmail.com)
