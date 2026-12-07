# Kithkeep

**A private, local-first digital legacy vault for organizing the documents, wishes, contacts, and recovery plan your loved ones may need.**

![Kithkeep Sanctuary Overview](src/assets/images/hero_legacy_sanctuary_1796613571370.jpg)

Kithkeep encrypts files, personal notes, legacy wishes, advisor contacts, and guardian recovery records directly in the browser using **Web Crypto AES-256-GCM** and **PBKDF2-HMAC-SHA-256** (600,000 iterations) before storing them locally in IndexedDB and `localStorage`. It pairs client-side encryption with **2-of-3 Shamir threshold guardian recovery**, printable emergency binder sheets, encrypted JSON backup export/restore, and automated cryptographic verification.

> **Security scope:** Kithkeep is a local-first cryptographic vault and planning workspace. Refer to [SECURITY.md](SECURITY.md) and [ROADMAP.md](ROADMAP.md) for threat boundaries and responsible testing guidelines.

---

## Visual Walkthrough (10 Project Visuals)

### 1. Calm Legacy Sanctuary & Overview Dashboard
![Kithkeep Sanctuary](src/assets/images/hero_legacy_sanctuary_1796613571370.jpg)
The **Overview** workspace greets you with your vault identifier, live safety readiness score, storage usage, check-in countdown, encrypted activity log, and quick-start legacy note templates.

### 2. Encrypted Document Vault & Drag-and-Drop Storage
![Encrypted Vault Documents](src/assets/images/vault_keepsake_documents_1796613572062.jpg)
Drag and drop PDFs, images, or documents (up to 25 MB per file, 100 MB per browser vault). Filenames, categories, timestamps, and file bytes are encrypted individually with fresh 96-bit AES-GCM IVs. Includes category filters, 4-way sorting, live search, in-memory image/PDF/text preview, and in-app note editing.

### 3. Legacy Plan, Wishes Checklist & Advisor Directory
![Legacy Wishes Journal](src/assets/images/legacy_wishes_journal_1796613573762.jpg)
Document your estate binder location, healthcare proxy, financial account map, dependent/pet care notes, and memorial wishes inside an encrypted checklist paired with a searchable directory of executors, estate attorneys, and physicians.

### 4. Circle of Trust & 2-of-3 Guardian Management
![Guardian Circle of Trust](src/assets/images/guardian_circle_trust_1796613572581.jpg)
Designate three trusted guardians with roles and optional email addresses. Download individual `.txt` share packets, track share delivery confirmation inside encrypted storage, and print dedicated guardian instruction cards.

### 5. Local Threshold Recovery Ceremony
![Recovery Key and Ledger](src/assets/images/recovery_ceremony_key_1796613572321.jpg)
Combine any two distinct guardian share files (or paste `KK1-...` share codes) to reconstruct the 256-bit vault key locally—either as a non-destructive **Recovery Rehearsal** or to unlock a restored backup and set a new passphrase.

### 6. Safety Checkup, Integrity Audit & Passphrase Rotation
![Safety Checkup Compass and Checklist](src/assets/images/safety_checkup_shield_1796613574161.jpg)
Monitor guardian readiness, backup recency, recovery rehearsal status, and check-in schedules. Rotate your passphrase without invalidating existing guardian shares, inspect `.json` backups prior to restoring, view storage usage by category, and verify decryption integrity across every record.

### 7. Zero-Knowledge Client Encryption Pipeline
![Zero-Knowledge Encryption Pipeline](src/assets/images/encryption_pipeline_diagram.svg)
Shows how your passphrase derives a key-wrapping key via PBKDF2-SHA-256 (600,000 rounds), unwraps the random 256-bit AES-GCM vault key in memory, and encrypts all keepsakes, metadata, wishes, and audit logs before storage.

### 8. 2-of-3 Shamir Threshold Recovery Diagram
![Shamir 2-of-3 Recovery Diagram](src/assets/images/shamir_recovery_diagram.svg)
Illustrates finite-field Shamir secret splitting over $\text{GF}(2^8)$: one share reveals zero information about the key, while any two shares reconstruct full vault access locally.

### 9. Vault Categories & Guided Legacy Templates
![Vault Categories and Templates](src/assets/images/vault_categories_emblems.svg)
Five built-in encrypted note templates (*Letter to my loved ones*, *Financial & account map*, *Will, deeds & legal records*, *Healthcare & care directives*, *Digital life & memorial wishes*) plus a one-click **Sample Legacy Pack** for immediate exploration.

### 10. Printable Emergency Binder & Guardian Instruction Packet
![Emergency Binder Cover Sheet](src/assets/images/emergency_binder_crest.svg)
Generates a redacted, print-ready estate cover sheet with your Vault ID, guardian names/roles, and advisor directory—strictly omitting passphrases, raw keys, and secret share tokens.

---

## Complete Feature Inventory

- **Passphrase Creation & Strength Meter**: 12+ character passphrase enforcement with real-time entropy and character diversity guidance (`vault-insights.js`).
- **Passphrase Rotation**: Re-wrap your vault key with a new PBKDF2 salt and passphrase while preserving encrypted items and all existing 2-of-3 guardian shares (`rewrapVaultKeyWithCurrentPassword` in `crypto.js`).
- **AES-256-GCM Encrypted Vault (`My Vault`)**:
  - Drag-and-drop multi-file upload with per-file (25 MB) and vault (100 MB) quotas
  - In-app **Encrypted Note Editor** & **5 Guided Legacy Templates**
  - In-memory **Decrypted Preview Modal** for images, PDFs, and text files (with `blob:` URL revocation on close)
  - Category filter tabs (`Personal note`, `Financial & Legal`, `Medical & Wishes`, `PDF`, `Image`, `File`), 4-way sorting, and live metadata search
  - Metadata editor (rename & recategorize encrypted items) and one-click Sample Legacy Pack loader
- **Legacy Plan & Wishes (`Legacy Plan`)**:
  - 6-item encrypted wishes & practical directives checklist with custom personal notes
  - Full CRUD directory for Executors, Estate Attorneys, Physicians, and Financial Advisors
  - Redacted **Printable Emergency Binder Cover Sheet** (`@media print`)
- **Circle of Trust (`Guardians`) & Recovery (`Recovery`)**:
  - 2-of-3 Shamir secret sharing over $\text{GF}(2^8)$ (`splitVaultKeyForGuardians`, `combineShares`)
  - Encrypted guardian delivery-status tracking, `.txt` share packet export, and printable per-guardian instruction briefs
  - Automatic extraction of `KK1-...` tokens from uploaded `.txt` share files, non-destructive recovery rehearsal, and post-recovery passphrase reset
- **Safety Checkup, Integrity & Backups (`Safety Checkup`)**:
  - Readiness checklist, configurable check-in reminder cadence (7–180 days), and inactivity auto-lock (5–30 minutes)
  - Encrypted JSON backup export/restore + **Backup Inspector** to preview backup contents before restoring
  - **Verify Vault Integrity** sweep across all IndexedDB records and encrypted descriptor sections
  - Storage breakdown by category, encrypted activity audit log, and typed-confirmation browser vault reset
- **Optional Google Sign-In Scaffold (`server.mjs`)**:
  - Authorization Code + PKCE, state, nonce, JWKS RS256 ID-token signature verification, and HttpOnly SameSite cookies (falls back seamlessly to local vault mode when unconfigured).

---

## Quick Start

Requirements: **Node.js 20.6+** (tested on Node.js 22) and a modern browser with Web Crypto and IndexedDB.

```sh
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) and click **Continue to my private vault** to create a vault or load the sample legacy pack.

### Automated Verification

```sh
npm test
npm run check
```

### Optional Google OAuth Environment

Copy `.env.example` to `.env` and populate your credentials if you want to enable Google Sign-In alongside local vault encryption:

```env
PORT=3000
APP_BASE_URL=http://localhost:3000
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
```

---

## Project Map

| File | Purpose |
| --- | --- |
| `index.html`, `styles.css` | Responsive workspace shell, accessible contrast, and `@media print` binder styles |
| `app.js` | State management, encrypted IndexedDB/localStorage sync, modals, previews, and views |
| `crypto.js` | Web Crypto PBKDF2 wrapping, passphrase rotation, AES-256-GCM, and Shamir sharing |
| `legacy.js` | Guided templates, wishes checklist, advisor contacts, audit log, field guide, and SVG schematics |
| `vault-insights.js` | Passphrase strength estimator, category storage analytics, backup inspector, and sample pack |
| `safety.js` | Safety readiness scoring, auto-lock controls, integrity audit, and security view |
| `session-lock.js` | Inactivity timer that locks the in-memory vault session |
| `server.mjs` | Node.js HTTP server for app assets, generated images, and optional Google OAuth |
| `src/assets/images/*` | 6 editorial photographs + 4 architectural SVG diagrams |
| `test/crypto.test.js` | Automated tests for wrapping, rotation, tamper detection, and Shamir recovery |
| `test/product.test.js` | Automated tests for safety checklist, idle lock, legacy plan, and vault insights |
| `SECURITY.md`, `ROADMAP.md` | Security boundaries, responsible use notes, and product roadmap |

---

## Maintainer

**Md Shabbir Mia** · [shabbirmia520@gmail.com](mailto:shabbirmia520@gmail.com)
