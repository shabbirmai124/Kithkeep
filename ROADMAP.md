# Product roadmap

This roadmap turns the prototype into a product in reviewable increments. Every milestone has an exit condition; a feature is not complete just because its screen exists.

## 0. Local prototype — implemented

- [x] Passphrase-wrapped random vault key
- [x] Local file encryption and encrypted metadata
- [x] 2-of-3 guardian shares and local reconstruction
- [x] Encrypted backup export and restore
- [x] Manual check-in and responsive dashboard
- [x] Private encrypted notes, vault search/sorting, and configurable local reminder intervals
- [x] Safety checkup for guardians, backup age, recovery rehearsal, and check-in status
- [x] Configurable inactivity auto-lock with tested timeout behavior
- [x] Optional Google OAuth scaffold with state, nonce, PKCE, token signature verification, and local session cookie
- [x] Unit checks for key wrapping, encryption, tamper detection, shares, safety scoring, and idle lock

## 1. Reliability and security evidence

- [ ] Cryptographic review of the Shamir implementation; use audited, maintained code or replace it
- [ ] Add known-answer and property-based tests for key wrapping and secret sharing
- [ ] Add browser E2E tests for all first-run, locked, unlocked, backup, recovery, and failure states
- [ ] Verify accessibility, keyboard operation, screen readers, reduced motion, and contrast
- [ ] Test browser storage quota failures, interrupted writes, malformed backups, and corrupt records
- [ ] Write a threat model and have an external reviewer challenge the trust assumptions

**Exit condition:** a reviewer can reproduce the documented recovery and failure cases using test data, and no data-loss issue remains open.

## 2. Customer discovery and product validation

- [ ] Interview at least 15 people across families, estate planning, and financial advising
- [ ] Identify the first narrow customer and highest-trust use case
- [ ] Test the language, onboarding, guardian ceremony, and willingness to pay
- [ ] Validate support expectations and the risks of delayed or mistaken release
- [ ] Document jurisdiction, data sensitivity, retention, and legal boundaries

**Exit condition:** a specific customer segment and problem are supported by interview evidence and a small pilot plan.

## 3. Hosted beta foundation

- [ ] Choose deployment region, data residency, database, object storage, and operations owner
- [ ] Make authentication and account lifecycle production-ready with persistent revocable sessions, CSRF defenses, rate limits, and recovery processes
- [ ] Add tenant isolation and authorization tests to every data route
- [ ] Add presigned upload/download, quotas, deletion, retention, and restore operations
- [ ] Add billing provider integration only after jurisdiction and tax review
- [ ] Add verified payment webhooks, idempotency, entitlement state, cancellation, and refunds
- [ ] Publish privacy policy, terms, support process, and deletion/export workflow

**Exit condition:** independent security review passes; recovery and deletion drills succeed; paid entitlements cannot be forged by the browser.

## 4. Guardian and heartbeat safety

- [ ] Guardian identity/contact verification and share rotation
- [ ] Reminder channels with verified delivery and bounce handling
- [ ] Explicit escalation schedule with grace periods and repeat confirmation
- [ ] Dispute, pause, revocation, and mistaken-deadline recovery paths
- [ ] Human review and legal safeguards before any release decision
- [ ] Abuse tests for compromised accounts, spoofed requests, coercion, and stale shares

**Exit condition:** an external legal and safety review approves the exact release ceremony; no single missed check-in releases access.

## 5. Responsible launch and growth

- [ ] Private beta with synthetic and volunteer-consented data
- [ ] Incident response, security contact, backups, monitoring, and support coverage
- [ ] Transparent pricing based on measured storage/support costs
- [ ] Accessibility and cross-browser verification
- [ ] Public security overview, architecture diagram, limitations, and change log
- [ ] Measure activation, backup completion, successful recovery drills, and retention

**Exit condition:** users can understand the promise and limitations, complete recovery without staff access to their data, and reach support when something goes wrong.

## Explicitly out of scope until reviewed

- Automatic release based only on inactivity
- Claims that data is “unhackable,” guaranteed forever, or legally sufficient
- Storing plaintext keys, seed phrases, or share fragments on the server
- Charging users before refunds, cancellation, taxes, data export, and incident handling are designed
