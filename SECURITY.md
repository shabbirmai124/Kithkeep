# Security notes

## Intended protection

This prototype encrypts file bytes and identifying file metadata in the browser with AES-256-GCM. The random vault key is wrapped by a password-derived AES-GCM key. Guardian shares are created on-device using a 2-of-3 Shamir split. Plaintext file data, titles, guardian names, and shares are not sent to the static server.

## Important boundaries

- This is an early prototype, not an audited security product. The Shamir implementation is original project code and needs independent cryptographic review before real-world reliance.
- An attacker controlling the browser, operating system, or a malicious app update can read data while the vault is unlocked. XSS is especially serious; keep dependencies and content sources tightly controlled.
- The local server uses HTTP on loopback. Do not expose it to a network or deploy it publicly as-is. Public use requires HTTPS, security review, hardened hosting, and a tested update process.
- Local browser data can be erased, corrupted, copied, or unavailable on another device. Encrypted backups must be created and restore-tested.
- A weak or reused passphrase is vulnerable to offline guessing if an attacker obtains the wrapped key. Choose a long, unique passphrase.
- Anyone holding two valid guardian shares can recover the vault key when they also have the matching encrypted backup. Shares must be delivered and stored separately.
- The check-in is only a local reminder. It does not contact anyone or trigger release.
- Inactivity auto-lock clears the app's active key reference after the selected idle period. It is a best-effort browser lock, not guaranteed memory erasure and not a substitute for locking the device.
- The safety checkup is based on local timestamps and configuration. Its percentage is not an audit result or a guarantee that a recovery will succeed.
- Optional Google Sign-In is implemented for local integration testing only. OAuth sessions live in server memory and disappear on restart. There is no durable user database, refresh-token storage, production deployment, or account-management workflow.
- Google sign-in protects the application account only. It does not unwrap the vault key. Google account recovery cannot recover encrypted vault contents.
- There is no cloud account storage, plan enforcement, payment, alerting, or automated release flow.

## Safe testing

Use synthetic files and test-only passphrases. Do not store seed phrases, passwords, identity documents, wills, or other irreplaceable data. Keep test shares and backups separate from real credentials.

## Reporting

This repository does not yet have a hosted security contact or vulnerability disclosure program. Before launch, designate a monitored contact, response owner, severity process, and private reporting route.
