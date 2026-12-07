import {
  createVaultKeys,
  unlockVault,
  encryptBytes,
  decryptBytes,
  encryptText,
  decryptText,
  splitVaultKeyForGuardians,
  combineShares,
  importRawKey,
  wrapRawVaultKey,
  rewrapVaultKeyWithCurrentPassword,
  vaultIdentifier,
  bytesToBase64,
  base64ToBytes,
} from './crypto.js';
import { buildSafetyChecklist, renderSafetyPage } from './safety.js';
import { installIdleLock } from './session-lock.js';
import {
  ASSET_PATHS,
  LEGACY_TEMPLATES,
  mergeWishes,
  summarizeWishes,
  appendAuditEntry,
  renderShamirDiagramSvg,
  renderCategoryEmblemSvg,
  renderEmergencyBinderCrestSvg,
  renderLegacyPlanPage,
  renderFieldGuideHtml,
} from './legacy.js';
import {
  evaluatePassphraseStrength,
  summarizeStorageByCategory,
  inspectBackupSummary,
  SAMPLE_LEGACY_PACK,
  buildOnboardingSteps,
  generateCheckinIcs,
  formatGuardianInviteMessage,
} from './vault-insights.js';

const DB_NAME = 'kithkeep-local-vault';
const STORE = 'encrypted-items';
const SETTINGS_KEY = 'kithkeep.vault.v1';
const MAX_FILE = 25 * 1024 * 1024;
const MAX_TOTAL = 100 * 1024 * 1024;
const CATEGORIES = ['All', 'Personal note', 'Financial & Legal', 'Medical & Wishes', 'PDF', 'Image', 'File'];

let descriptor = null;
let vaultKey = null;
let recoveredRawKey = null;
let guardians = [];
let wishes = [];
let contacts = [];
let auditLog = [];
let ownerDisplayName = 'Vault Owner';
let currentView = 'overview';
let memoryItems = [];
let currentSort = 'newest';
let currentCategory = 'All';
let searchTerm = '';
let googleEnabled = false;
let authUser = null;
let lastIntegrityMessage = '';
let previewObjectUrl = null;

const $ = (selector, root = document) => root.querySelector(selector);
const escapeHtml = (text = '') => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const formatBytes = (bytes) => bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
const formatDate = (date) => new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(date));
const formatDateTime = (date) => new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }).format(new Date(date));

const toast = (message, kind = '') => {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  $('#toast-root').append(el);
  setTimeout(() => el.remove(), 3800);
};

const openDb = () => new Promise((resolve, reject) => {
  const request = indexedDB.open(DB_NAME, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'id' });
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

async function dbAll() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE).objectStore(STORE).getAll();
    request.onsuccess = () => { db.close(); resolve(request.result); };
    request.onerror = () => { db.close(); reject(request.error); };
  });
}
async function dbPut(record) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(record);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}
async function dbDelete(id) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(id);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}
async function dbReplace(items) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    const store = tx.objectStore(STORE);
    store.clear();
    for (const item of items) store.put(item);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

function storeDescriptor() {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor));
}
function markBackupStale() {
  if (descriptor?.backupAt) {
    delete descriptor.backupAt;
    storeDescriptor();
  }
}
async function persistEncryptedSections({ nextWishes, nextContacts, nextAudit } = {}) {
  if (!vaultKey || !descriptor) return;
  if (nextWishes !== undefined) {
    wishes = nextWishes;
    descriptor.legacyPlan = await encryptText(JSON.stringify(wishes), vaultKey);
  }
  if (nextContacts !== undefined) {
    contacts = nextContacts;
    descriptor.contacts = await encryptText(JSON.stringify(contacts), vaultKey);
  }
  if (nextAudit !== undefined) {
    auditLog = nextAudit;
    descriptor.auditLog = await encryptText(JSON.stringify(auditLog), vaultKey);
  }
  storeDescriptor();
}
async function recordAudit(action, detail) {
  if (!vaultKey || !descriptor) return;
  const next = appendAuditEntry(auditLog, action, detail);
  await persistEncryptedSections({ nextAudit: next });
}

async function hydrateEncryptedState() {
  const encrypted = await dbAll();
  memoryItems = await Promise.all(encrypted.map(async (item) => {
    const metadata = JSON.parse(await decryptText(item.metadata, vaultKey));
    return { ...item, ...metadata };
  }));
  memoryItems.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

  guardians = descriptor.guardians ? JSON.parse(await decryptText(descriptor.guardians, vaultKey)) : [];
  wishes = descriptor.legacyPlan ? mergeWishes(JSON.parse(await decryptText(descriptor.legacyPlan, vaultKey))) : mergeWishes([]);
  contacts = descriptor.contacts ? JSON.parse(await decryptText(descriptor.contacts, vaultKey)) : [];
  auditLog = descriptor.auditLog ? JSON.parse(await decryptText(descriptor.auditLog, vaultKey)) : [];
  if (descriptor.owner) {
    try {
      ownerDisplayName = await decryptText(descriptor.owner, vaultKey);
    } catch {
      ownerDisplayName = authUser?.name || 'Vault Owner';
    }
  } else {
    ownerDisplayName = authUser?.name || 'Vault Owner';
  }

  updateNavCounters();
  updateProfile(authUser, ownerDisplayName);
}

function updateNavCounters() {
  const fileCount = $('#nav-file-count');
  if (fileCount) fileCount.textContent = String(memoryItems.length);
  const wishCount = $('#nav-wish-count');
  if (wishCount) {
    const summary = summarizeWishes(wishes);
    wishCount.textContent = `${summary.completed}/${summary.total}`;
  }
}

function getUsage() {
  return memoryItems.reduce((total, item) => total + item.size, 0);
}

function checkinState() {
  const deadline = new Date(descriptor.checkInAt).getTime() + descriptor.heartbeatDays * 86400000;
  const days = Math.ceil((deadline - Date.now()) / 86400000);
  return { days: Math.max(0, days), deadline, percent: Math.max(4, Math.min(100, (days / descriptor.heartbeatDays) * 100)) };
}

function validateDescriptor(value) {
  const isHex = (input, length) => typeof input === 'string' && input.length === length && /^[0-9a-f]+$/i.test(input);
  const isEncryptedBlob = (blob) => blob && isHex(blob.iv, 24) && typeof blob.ciphertext === 'string' && /^[0-9a-f]+$/i.test(blob.ciphertext) && blob.ciphertext.length >= 32;
  if (!value || value.version !== 1 || !isHex(value.salt, 32) || !isHex(value.wrappingIv, 24) || !isHex(value.wrappedKey, 96) || value.iterations !== 600_000 || ![7, 14, 30, 60, 90, 180].includes(value.heartbeatDays) || !Number.isFinite(Date.parse(value.checkInAt))) {
    throw new Error('This backup has an invalid or unsupported vault descriptor.');
  }
  if (value.accountSub !== undefined && typeof value.accountSub !== 'string') throw new Error('This backup has invalid account binding data.');
  for (const field of ['guardians', 'legacyPlan', 'contacts', 'auditLog', 'owner']) {
    if (value[field] !== undefined && !isEncryptedBlob(value[field])) {
      throw new Error(`This backup has invalid encrypted ${field} data.`);
    }
  }
  if (value.autoLockMinutes !== undefined && ![5, 10, 15, 30].includes(value.autoLockMinutes)) throw new Error('This backup has an invalid auto-lock setting.');
  for (const date of [value.backupAt, value.recoveryTestAt]) {
    if (date !== undefined && !Number.isFinite(Date.parse(date))) throw new Error('This backup has an invalid safety-check date.');
  }
  return value;
}

function extractShareToken(rawInput = '') {
  const match = /KK1-([0-9a-f]{2})-([0-9a-f]{64})/i.exec(String(rawInput));
  return match ? `KK1-${match[1].toLowerCase()}-${match[2].toLowerCase()}` : String(rawInput).trim();
}

function passWrap(targetId, inputHtml) {
  return `<div class="pass-wrap">${inputHtml}<button type="button" class="pass-toggle" data-action="toggle-pass-vis" data-target="${targetId}" aria-label="Show passphrase" aria-pressed="false">Show</button></div>`;
}

function showSetup() {
  const isExisting = Boolean(localStorage.getItem(SETTINGS_KEY));
  const ownerName = authUser?.name || '';
  $('#modal-root').innerHTML = `
    <div class="unlock-screen">
      <div class="welcome-shell">
        <div class="welcome-visual">
          <img src="${ASSET_PATHS.hero}" alt="Warm sunlit botanical desk with linen keepsake folio and brass key" referrerpolicy="no-referrer">
          <div class="welcome-scrim">
            <div class="eyebrow" style="color:#dfece0">Client-side encrypted legacy vault</div>
            <h2>Prepare what your people may need, when they need it.</h2>
            <p>Files, personal letters, advisor contacts, and 2-of-3 guardian shares encrypted locally with AES-256-GCM before saving.</p>
          </div>
        </div>
        <form class="unlock-card" id="unlock-form">
          <a class="brand" href="#"><span class="brand-mark">k</span><span>kithkeep</span></a>
          <div class="eyebrow">A little peace of mind</div>
          <h1>${isExisting ? 'Welcome back.' : 'Keep what matters close.'}</h1>
          <p>${isExisting ? 'Enter your vault passphrase to unlock your encrypted keepsakes.' : 'Create a private vault for the things your loved ones may need, when they need them.'}</p>
          ${isExisting ? `<div class="account-hint">${authUser ? `Signed in with Google as <strong>${escapeHtml(authUser.email)}</strong>.` : 'This is your local vault on this browser.'} The passphrase is what decrypts this vault.</div>` : ''}
          ${!isExisting ? `<label class="field-label" for="owner-name">Your name (optional)</label><input class="input" id="owner-name" maxlength="70" value="${escapeHtml(ownerName)}" placeholder="How should we address you?">` : ''}
          <label class="field-label" for="passphrase">${isExisting ? 'Vault passphrase' : 'Create a strong passphrase'}</label>
          ${passWrap('passphrase', `<input class="input" id="passphrase" type="password" minlength="12" autocomplete="${isExisting ? 'current-password' : 'new-password'}" required placeholder="At least 12 characters">`)}
          ${!isExisting ? '<div id="passphrase-strength" class="strength-box"><div class="strength-bar"><span data-score="0"></span></div><small class="field-help">Use at least 12 characters—longer passphrases or multi-word phrases work best.</small></div>' : ''}
          <div id="confirm-wrap" ${isExisting ? 'hidden' : ''}>
            <label class="field-label" for="confirm-passphrase">Confirm passphrase</label>
            ${passWrap('confirm-passphrase', `<input class="input" id="confirm-passphrase" type="password" minlength="12" autocomplete="new-password" ${isExisting ? '' : 'required'} placeholder="Enter it once more">`)}
          </div>
          <p id="unlock-error" class="field-help" role="alert" style="color:#a44c3c"></p>
          <button class="btn btn-primary" style="width:100%;margin-top:12px" type="submit">${isExisting ? 'Unlock my vault' : 'Create my private vault'} <span>→</span></button>
          <button type="button" class="btn btn-secondary" style="width:100%;margin-top:8px" data-action="restore-from-lock">Restore an encrypted backup</button>
          ${isExisting ? '<button type="button" class="btn btn-secondary" style="width:100%;margin-top:8px" data-action="go-recovery">Recover with guardian shares</button>' : ''}
          <div class="unlock-foot">Your passphrase never leaves this browser. If you forget your passphrase, recovery requires two guardian shares and your encrypted backup.</div>
        </form>
      </div>
    </div>
  `;
}

function showSignIn() {
  $('#modal-root').innerHTML = `
    <div class="unlock-screen">
      <div class="welcome-shell">
        <div class="welcome-visual">
          <img src="${ASSET_PATHS.hero}" alt="Warm sunlit botanical desk with linen keepsake folio and brass key" referrerpolicy="no-referrer">
          <div class="welcome-scrim">
            <div class="eyebrow" style="color:#dfece0">Zero-knowledge workspace</div>
            <h2>Calm organization for documents, wishes, and trusted guardians.</h2>
            <p>Every keepsake, note, contact, and guardian record is encrypted in your browser before touching local storage.</p>
          </div>
        </div>
        <section class="unlock-card sign-in-card">
          <a class="brand" href="#"><span class="brand-mark">k</span><span>kithkeep</span></a>
          <div class="eyebrow">A calmer way to plan ahead</div>
          <h1>Welcome to your private space.</h1>
          <p>${googleEnabled ? 'Use your Google account to sign in. Your Google password stays with Google; Kithkeep never asks you to enter or store it.' : 'Open your local encrypted vault directly in this browser, or configure Google Sign-In for account binding.'}</p>
          ${googleEnabled
            ? '<a class="btn btn-primary google-button" href="/auth/google"><span class="google-g">G</span>Continue with Google</a><a class="account-recovery" href="https://accounts.google.com/signin/recovery" rel="noreferrer">Recover your Google account</a><button class="btn btn-secondary local-demo-button" data-action="continue-local">Use local vault without Google</button>'
            : '<div class="notice notice-blue"><strong>Local vault mode active.</strong> Your encrypted files, legacy plan, and guardian shares run completely locally in this browser. Optional Google Sign-In can be configured via environment variables.</div><button class="btn btn-primary local-demo-button" data-action="continue-local">Continue to my private vault →</button>'}
          <div class="unlock-foot">Your encrypted vault remains stored on this device. Export regular encrypted JSON backups to preserve access across devices.</div>
        </section>
      </div>
    </div>
  `;
}

function updateProfile(user = null, customOwner = null) {
  const row = $('.profile-row');
  if (!row) return;
  const displayName = user?.name || customOwner || 'Vault Owner';
  const subtitle = user?.email || 'Local encrypted vault';
  const initial = escapeHtml(displayName.slice(0, 1).toUpperCase() || 'K');
  row.innerHTML = `<span class="avatar">${initial}</span><span><strong>${escapeHtml(displayName)}</strong><small>${escapeHtml(subtitle)}</small></span>${user ? '<span class="more">Google</span>' : ''}`;
  const signout = $('#google-signout');
  if (signout) signout.hidden = !user;
}

async function initializeAuth() {
  try {
    const [statusResponse, sessionResponse] = await Promise.all([
      fetch('/api/auth/status', { cache: 'no-store' }),
      fetch('/api/auth/me', { cache: 'no-store' }),
    ]);
    if (statusResponse.ok) googleEnabled = (await statusResponse.json()).googleEnabled === true;
    if (sessionResponse.ok) authUser = (await sessionResponse.json()).user;
  } catch { /* Local demo mode works if auth endpoints are unavailable. */ }
  updateProfile(authUser);
  if (!authUser) showSignIn();
  else showSetup();
}

function header(title, eyebrow, subtitle, action = '') {
  return `<div class="page-heading"><div><div class="eyebrow">${eyebrow}</div><h1>${title}</h1><p>${subtitle}</p></div>${action}</div>`;
}

function emptyState(icon, title, body, action, view = 'vault') {
  return `<div class="empty-state"><div class="empty-icon">${icon}</div><strong>${title}</strong><p>${body}</p>${action ? `<button class="btn btn-secondary" data-view="${view}">${action}</button>` : ''}</div>`;
}

function overviewHtml() {
  const checkin = checkinState();
  const safety = buildSafetyChecklist(descriptor, guardians.length);
  const wishSummary = summarizeWishes(wishes);
  const onboarding = buildOnboardingSteps({
    itemCount: memoryItems.length,
    wishCompleted: wishSummary.completed,
    contactCount: contacts.length,
    guardianCount: guardians.length,
    hasBackup: Boolean(descriptor?.backupAt),
  });
  const pinnedItems = memoryItems.filter((item) => item.pinned).slice(0, 3);
  const next = new Date(checkin.deadline);
  const activity = memoryItems.slice(0, 3).map((item) => `
    <div class="activity-row">
      <div class="activity-icon">${renderCategoryEmblemSvg(item.category)}</div>
      <div>
        <strong>${escapeHtml(item.name)}</strong>
        <small>${escapeHtml(item.category || 'File')} · ${formatBytes(item.size)}${item.pinned ? ' · Essential' : ''}</small>
      </div>
      <span class="activity-time tabular-nums">${formatDate(item.createdAt)}</span>
    </div>
  `).join('');

  const auditPreview = auditLog.slice(0, 4).map((entry) => `
    <div class="audit-row">
      <div><strong>${escapeHtml(entry.action)}</strong><small>${escapeHtml(entry.detail)}</small></div>
      <span class="activity-time tabular-nums">${formatDateTime(entry.at)}</span>
    </div>
  `).join('');

  const quickTemplates = LEGACY_TEMPLATES.slice(0, 3).map((tpl) => `
    <button type="button" class="template-chip" data-action="use-template" data-id="${tpl.id}">
      <strong>${escapeHtml(tpl.title)}</strong>
      <small>${escapeHtml(tpl.category)}</small>
    </button>
  `).join('');

  const onboardingHtml = !onboarding.allDone ? `
    <section class="panel onboarding-card">
      <div class="panel-head">
        <h3>Getting started checklist</h3>
        <span class="field-help tabular-nums" style="margin:0">${onboarding.doneCount} of ${onboarding.total} completed</span>
      </div>
      <div class="onboarding-list">
        ${onboarding.steps.map((step) => `
          <div class="onboarding-step ${step.done ? 'is-done' : ''}">
            <span class="onboarding-check" aria-hidden="true">${step.done ? '✓' : '·'}</span>
            <span class="onboarding-label">${escapeHtml(step.label)}</span>
            ${step.done ? '<span class="meta-inline">Done</span>' : `<button type="button" class="btn btn-secondary btn-compact" ${step.view ? `data-view="${step.view}"` : `data-action="${step.action}"`}>${escapeHtml(step.cta)}</button>`}
          </div>
        `).join('')}
      </div>
    </section>
  ` : '';

  const pinnedHtml = pinnedItems.length ? `
    <section class="panel" style="margin-bottom:18px">
      <div class="panel-head">
        <h3>Pinned essential keepsakes</h3>
        <button type="button" data-view="vault">Manage in vault →</button>
      </div>
      <div class="pinned-grid">
        ${pinnedItems.map((item) => `
          <button type="button" class="pinned-chip" data-action="preview" data-id="${escapeHtml(item.id)}">
            <span class="activity-icon">${renderCategoryEmblemSvg(item.category)}</span>
            <span class="pinned-copy">
              <strong>${escapeHtml(item.name)}</strong>
              <small>${escapeHtml(item.guidanceNote || `${item.category || 'File'} · ${formatBytes(item.size)}`)}</small>
            </span>
          </button>
        `).join('')}
      </div>
    </section>
  ` : '';

  const guardianWord = guardians.length === 1 ? 'guardian' : 'guardians';

  return `
    ${header(
      'A thoughtful plan starts here.',
      'Your private legacy space',
      'A calm, secure place for the documents, wishes, and people who matter.',
      '<div class="heading-actions"><button class="btn btn-secondary" data-view="legacy">Legacy plan</button><button class="btn btn-primary" data-action="add-file">＋ Add to vault</button></div>'
    )}
    <section class="hero-card hero-editorial">
      <div class="hero-copy">
        <div class="hero-id-row">
          <div class="eyebrow" style="margin:0">Vault ${escapeHtml(vaultIdentifier(descriptor))}</div>
          <button type="button" class="btn-inline-link" data-action="copy-vault-id">Copy ID</button>
        </div>
        <h2>Your people are worth planning for.</h2>
        <p>Keep essential files, encrypted wishes, and advisor contacts together—and establish a 2-of-3 guardian recovery plan.</p>
        <div class="hero-cta-row">
          <button class="btn btn-primary" data-view="${guardians.length < 3 ? 'guardians' : 'legacy'}">${guardians.length < 3 ? 'Set up your guardians →' : 'Review legacy plan →'}</button>
          <button class="btn btn-secondary" data-action="open-guide">Visual field guide</button>
        </div>
      </div>
      <div class="hero-media">
        <img src="${ASSET_PATHS.hero}" alt="Sunlit botanical study desk with cream archival folio and brass key" referrerpolicy="no-referrer">
      </div>
    </section>

    ${onboardingHtml}
    ${pinnedHtml}

    <button type="button" class="safety-banner" data-view="safety">
      <span class="safety-banner-icon" aria-hidden="true">${safety.readyCount === safety.total ? '✓' : '!'}</span>
      <span>
        <strong>Safety &amp; recovery checkup · ${safety.readyCount} of ${safety.total} safeguards current</strong>
        <small>Legacy plan ${wishSummary.completed}/${wishSummary.total} complete · Vault usage ${formatBytes(getUsage())} of 100 MB</small>
      </span>
      <span class="safety-banner-score tabular-nums">${safety.percent}%<b>→</b></span>
    </button>

    <div class="stats-grid">
      <article class="stat-card">
        <div class="stat-top"><span>Items kept safe</span><span>↗</span></div>
        <div class="stat-value tabular-nums">${memoryItems.length} <span>${memoryItems.length === 1 ? 'item' : 'items'}</span></div>
        <div class="stat-foot">${formatBytes(getUsage())} encrypted on this device</div>
      </article>
      <article class="stat-card">
        <div class="stat-top"><span>Circle of trust</span><span>♧</span></div>
        <div class="stat-value tabular-nums">${guardians.length} <span>${guardianWord}</span></div>
        <div class="stat-foot">${guardians.length >= 2 ? '2-of-3 recovery shares active' : 'Add 3 trusted people to enable recovery'}</div>
      </article>
      <article class="stat-card">
        <div class="stat-top"><span>Your next check-in</span><span>◷</span></div>
        <div class="stat-value tabular-nums">${checkin.days}<span> days</span></div>
        <div class="stat-foot">${formatDate(next)} · ${descriptor.heartbeatDays}-day reminder</div>
      </article>
    </div>

    <div class="lower-grid">
      <section class="panel">
        <div class="panel-head"><h3>Recently added</h3><button data-view="vault">View your vault →</button></div>
        ${activity || emptyState('▤', 'Your vault is ready for its first item', 'Add a document, photo, or load sample encrypted keepsakes to explore the workflow.', 'Open vault', 'vault')}
        ${!memoryItems.length ? '<div style="margin-top:12px"><button type="button" class="btn btn-secondary btn-compact" data-action="load-sample-pack">Load sample encrypted legacy pack</button></div>' : ''}
        <div class="template-strip">
          <div class="field-label" style="margin-top:16px">Quick-start encrypted note templates</div>
          <div class="template-chips">${quickTemplates}</div>
        </div>
      </section>
      <div class="side-stack">
        <section class="checkin-card">
          <div class="checkin-title">A regular hello keeps your plan current.</div>
          <p>Check in when it suits you. This local workspace tracks your reminder schedule without sending external alerts.</p>
          <div class="checkin-progress"><span style="width:${checkin.percent}%"></span></div>
          <div class="checkin-meta tabular-nums"><span>Last check-in: ${formatDate(descriptor.checkInAt)}</span><span>${checkin.days} days left</span></div>
          <div class="checkin-buttons">
            <button class="btn btn-secondary" data-action="checkin">✓ &nbsp;I’m here — reset reminder</button>
            <button class="btn btn-quiet" data-action="configure-interval">Adjust interval</button>
            <button class="btn btn-quiet" data-action="download-ics">Add reminder to calendar (.ics)</button>
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>Encrypted activity log</h3><button data-view="safety">Integrity →</button></div>
          ${auditPreview || '<p class="field-help" style="margin:0">Security and vault actions appear here as you work.</p>'}
        </section>
      </div>
    </div>
  `;
}

function vaultHtml() {
  const sortItems = [...memoryItems].sort((a, b) => {
    const pinDelta = (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0);
    if (pinDelta !== 0) return pinDelta;
    if (currentSort === 'oldest') return new Date(a.createdAt) - new Date(b.createdAt);
    if (currentSort === 'name') return a.name.localeCompare(b.name);
    if (currentSort === 'largest') return b.size - a.size;
    return new Date(b.createdAt) - new Date(a.createdAt);
  });

  const filtered = sortItems.filter((item) => {
    const matchesCat = currentCategory === 'All' || (item.category || 'File') === currentCategory;
    const matchesQuery = `${item.name} ${item.category || ''} ${item.guidanceNote || ''}`.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesCat && matchesQuery;
  });

  const filterTabs = CATEGORIES.map((cat) => `
    <button type="button" class="filter-tab ${currentCategory === cat ? 'active' : ''}" data-action="set-category" data-category="${escapeHtml(cat)}">${escapeHtml(cat)}</button>
  `).join('');

  const cards = filtered.map((item) => `
    <article class="file-card ${item.pinned ? 'is-pinned' : ''}">
      <div class="file-card-top">
        <div class="file-icon">${renderCategoryEmblemSvg(item.category)}</div>
        <div class="file-card-actions-top">
          <button type="button" class="btn-icon-quiet pin-btn ${item.pinned ? 'is-active' : ''}" data-action="toggle-pin" data-id="${item.id}" aria-pressed="${item.pinned ? 'true' : 'false'}" title="${item.pinned ? 'Unpin essential keepsake' : 'Pin as essential keepsake'}" aria-label="${item.pinned ? 'Unpin' : 'Pin'} ${escapeHtml(item.name)}">${item.pinned ? '★' : '☆'}</button>
          <button type="button" class="btn-icon-quiet" data-action="edit-meta" data-id="${item.id}" title="Edit title, category, or guidance note" aria-label="Edit ${escapeHtml(item.name)}">✎</button>
        </div>
      </div>
      <div class="file-title" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</div>
      <div class="file-meta tabular-nums">${item.pinned ? 'Essential · ' : ''}${escapeHtml(item.category || 'File')} · ${formatBytes(item.size)} · ${formatDate(item.createdAt)}</div>
      ${item.guidanceNote ? `<p class="file-guidance">${escapeHtml(item.guidanceNote)}</p>` : ''}
      <div class="file-actions">
        <button type="button" class="btn btn-secondary" data-action="preview" data-id="${item.id}">${item.kind === 'note' ? 'Open & edit' : 'Preview'}</button>
        <button type="button" class="btn btn-secondary" data-action="download" data-id="${item.id}">Download</button>
        <button type="button" class="btn btn-quiet" data-action="delete" data-id="${item.id}" aria-label="Remove ${escapeHtml(item.name)}">Remove</button>
      </div>
    </article>
  `).join('');

  const empty = searchTerm || currentCategory !== 'All'
    ? `<div class="empty-state"><div class="empty-icon">⌕</div><strong>No matching keepsakes</strong><p>Try clearing your filter or search terms.</p><button class="btn btn-secondary" data-action="clear-search">Show all items</button></div>`
    : emptyState('▤', 'A place for what matters', 'Upload a document, photo, or choose a guided legacy template below.', 'Add your first file');

  const templateCards = LEGACY_TEMPLATES.map((tpl) => `
    <button type="button" class="template-card" data-action="use-template" data-id="${tpl.id}">
      <strong>${escapeHtml(tpl.title)}</strong>
      <span>${escapeHtml(tpl.category)}</span>
      <small>${escapeHtml(tpl.summary)}</small>
    </button>
  `).join('');

  return `
    ${header(
      'Your private vault',
      'The important things',
      'Files, images, and notes are encrypted with AES-256-GCM before being saved on this device.',
      '<div class="heading-actions"><button class="btn btn-secondary" data-action="add-note">＋ Write a note</button><button class="btn btn-primary" data-action="add-file">＋ Add files</button></div>'
    )}
    <section class="editorial-split">
      <div class="editorial-media">
        <img src="${ASSET_PATHS.vault}" alt="Sage linen document portfolio with cream archival envelopes on pale travertine" referrerpolicy="no-referrer">
        <div class="media-fallback">Encrypted Vault</div>
      </div>
      <div class="editorial-body">
        <div class="eyebrow">Drag &amp; drop encrypted upload</div>
        <h2>Store documents, photos, and personal notes locally</h2>
        <p>Drag files directly into the drop zone below (up to 25 MB per file, 100 MB total). Filenames, categories, and contents are encrypted in memory.</p>
        <div class="dropzone" id="vault-dropzone" tabindex="0" role="button" aria-label="Drop files here or click to browse">
          <strong>Drop files here to encrypt &amp; save</strong>
          <small>PDFs, images, text files, and documents · Browser-encrypted before storage</small>
        </div>
      </div>
    </section>

    <div class="filter-bar" role="tablist" aria-label="Filter keepsakes by category">${filterTabs}</div>

    <div class="vault-toolbar">
      <form id="search-form" class="search-form">
        <span aria-hidden="true">⌕</span>
        <input class="input" id="file-search" type="search" value="${escapeHtml(searchTerm)}" placeholder="Search keepsakes by title or category">
        <button class="btn btn-secondary" type="submit">Search</button>
      </form>
      <div class="sort-wrap">
        <label class="sr-only" for="sort-select">Sort order</label>
        <select id="sort-select" class="input sort-select">
          <option value="newest" ${currentSort === 'newest' ? 'selected' : ''}>Newest first</option>
          <option value="oldest" ${currentSort === 'oldest' ? 'selected' : ''}>Oldest first</option>
          <option value="name" ${currentSort === 'name' ? 'selected' : ''}>Name A–Z</option>
          <option value="largest" ${currentSort === 'largest' ? 'selected' : ''}>Largest first</option>
        </select>
      </div>
    </div>

    <div class="panel-head">
      <h3 class="tabular-nums">${filtered.length} of ${memoryItems.length} ${memoryItems.length === 1 ? 'keepsake' : 'keepsakes'} · ${formatBytes(getUsage())} of 100 MB</h3>
      <button type="button" data-action="export-backup">Export encrypted backup ↓</button>
    </div>

    <div class="vault-grid">${cards || empty}</div>

    <section class="panel" style="margin-top:24px">
      <div class="panel-head">
        <h3>Guided legacy note templates</h3>
        <span class="field-help">Pre-structured encrypted notes</span>
      </div>
      <div class="templates-grid">${templateCards}</div>
    </section>

    <input id="file-input" type="file" multiple hidden>
  `;
}

function guardiansHtml() {
  const cards = guardians.map((guardian, index) => `
    <article class="guardian-card">
      <div class="guardian-top">
        <div class="guardian-avatar">${escapeHtml(guardian.name.slice(0, 1).toUpperCase())}</div>
        <div>
          <div class="guardian-name">${escapeHtml(guardian.name)}</div>
          <div class="guardian-label">Guardian ${index + 1}${guardian.role ? ` · ${escapeHtml(guardian.role)}` : ''}${guardian.email ? ` · ${escapeHtml(guardian.email)}` : ''}</div>
        </div>
      </div>
      <div class="meta-row-clean" style="margin:12px 0 8px">
        <span>${guardian.delivered ? '✓ Share delivered & confirmed' : 'Pending share delivery'}</span>
      </div>
      <p>Keep this share file separate from the others. Any two of the three shares reconstruct the vault key locally.</p>
      <div class="guardian-card-actions">
        <button type="button" class="btn btn-secondary btn-compact" data-action="download-share" data-id="${index}">↓ Share .txt</button>
        <button type="button" class="btn btn-secondary btn-compact" data-action="copy-share" data-id="${index}">Copy code</button>
        <button type="button" class="btn btn-secondary btn-compact" data-action="copy-invite" data-id="${index}">Copy invite</button>
        <button type="button" class="btn btn-secondary btn-compact" data-action="print-guardian-card" data-id="${index}">Print card</button>
        <button type="button" class="btn btn-quiet btn-compact" data-action="toggle-delivered" data-id="${index}">${guardian.delivered ? 'Mark pending' : 'Mark delivered'}</button>
      </div>
    </article>
  `).join('');

  const setup = guardians.length
    ? ''
    : emptyState('♧', 'Choose the people you trust', 'Create three individual recovery shares. Any two can unlock the vault together.', 'Set up guardians', 'guardians');

  return `
    ${header(
      'Your circle of trust',
      'Guardian recovery',
      'Choose three trusted people who can combine shares to restore vault access if needed.',
      guardians.length < 2
        ? '<button class="btn btn-primary" data-action="setup-guardians">＋ Set up guardians</button>'
        : '<button class="btn btn-secondary" data-action="setup-guardians">↻ &nbsp;Regenerate shares</button>'
    )}
    <section class="editorial-split">
      <div class="editorial-media">
        <img src="${ASSET_PATHS.guardians}" alt="Two hands gently exchanging a wax-sealed cream linen envelope across an oak table" referrerpolicy="no-referrer">
        <div class="media-fallback">Circle of Trust</div>
      </div>
      <div class="editorial-body">
        <div class="eyebrow">2-of-3 Shamir threshold</div>
        <h2>No single person can open your vault alone</h2>
        <p>Kithkeep splits your vault key into three mathematical shares. Each guardian holds one file, and any two together can unlock a backup—while a single share reveals zero information.</p>
        <div class="editorial-actions">
          <button type="button" class="btn btn-primary" data-action="setup-guardians">${guardians.length ? 'Update or regenerate shares' : 'Create 3 guardian shares'}</button>
          <button type="button" class="btn btn-secondary" data-view="recovery">Practice recovery →</button>
        </div>
      </div>
    </section>

    ${guardians.length ? `<div class="guardian-grid">${cards}</div>` : setup}

    <section class="panel" style="margin-top:18px">
      <div class="panel-head"><h3>How 2-of-3 threshold recovery works</h3><span class="field-help">Shamir GF(2⁸)</span></div>
      ${renderShamirDiagramSvg()}
    </section>
  `;
}

function recoveryHtml() {
  return `
    ${header('A careful way back in.', 'Guardian recovery', 'Bring together any two distinct guardian shares to unlock an encrypted vault or backup.', '')}
    <section class="editorial-split">
      <div class="editorial-media">
        <img src="${ASSET_PATHS.recovery}" alt="Brushed brass mechanical key beside embossed sage linen archive ledger" referrerpolicy="no-referrer">
        <div class="media-fallback">Vault Recovery</div>
      </div>
      <div class="editorial-body">
        <div class="eyebrow">Zero-knowledge reconstruction</div>
        <h2>Reconstruct access locally without a central server</h2>
        <p>To recover on a new browser or device, first click <strong>Restore backup</strong> in the sidebar to load your encrypted JSON file, then provide two guardian shares below.</p>
        ${renderShamirDiagramSvg()}
      </div>
    </section>

    <section class="panel recovery-card">
      <h2>Reconstruct vault access</h2>
      <p>Paste two guardian share codes, drop <code>.txt</code> share files straight into either box, or select both files together.</p>
      <label class="field-label" for="share-one">Guardian share one</label>
      <textarea class="textarea recovery-drop" id="share-one" placeholder="Paste KK1-... code or drop a guardian .txt file here"></textarea>
      <label class="field-label" for="share-two">Guardian share two</label>
      <textarea class="textarea recovery-drop" id="share-two" placeholder="Paste second KK1-... code or drop a guardian .txt file here"></textarea>
      <label class="field-label" for="share-files">Or select two downloaded share files</label>
      <input class="input" id="share-files" type="file" accept=".txt,text/plain" multiple>
      <div class="field-help">Select two distinct <code>kithkeep-guardian-*.txt</code> files. Everything stays in your browser.</div>
      <div id="recovery-result" class="field-help" role="status" style="margin-top:14px"></div>
      <div class="guardian-actions">
        <button type="button" class="btn btn-primary" data-action="recover">Reconstruct and unlock</button>
        <button type="button" class="btn btn-secondary" data-action="test-recovery">Test shares (safe rehearsal)</button>
      </div>
    </section>
  `;
}

function render() {
  const titleMap = {
    overview: 'Overview',
    vault: 'My vault',
    legacy: 'Legacy plan',
    guardians: 'Guardians',
    recovery: 'Recovery',
    safety: 'Safety checkup',
  };
  $('#crumb-current').textContent = titleMap[currentView] || 'Overview';
  document.querySelectorAll('.nav-item[data-view]').forEach((button) => {
    button.classList.toggle('active', button.dataset.view === currentView);
  });
  updateNavCounters();

  const content = $('#content');
  if (currentView === 'vault') {
    content.innerHTML = vaultHtml();
    wireDropzone();
  } else if (currentView === 'legacy') {
    content.innerHTML = renderLegacyPlanPage({
      wishes,
      contacts,
      ownerName: ownerDisplayName,
      vaultId: vaultIdentifier(descriptor),
      guardians,
      memoryItems,
    });
  } else if (currentView === 'guardians') {
    content.innerHTML = guardiansHtml();
  } else if (currentView === 'recovery') {
    content.innerHTML = recoveryHtml();
    wireRecoveryDrop();
  } else if (currentView === 'safety') {
    const breakdown = summarizeStorageByCategory(memoryItems).categories.map((row) => ({
      ...row,
      formattedBytes: formatBytes(row.bytes),
    }));
    content.innerHTML = renderSafetyPage(descriptor, guardians.length, {
      integrityStatus: lastIntegrityMessage,
      usedLabel: `${formatBytes(getUsage())} of 100 MB used`,
      categoryBreakdown: breakdown,
    });
  } else {
    content.innerHTML = overviewHtml();
  }
}

function wireRecoveryDrop() {
  document.querySelectorAll('.recovery-drop').forEach((area) => {
    area.addEventListener('dragover', (e) => { e.preventDefault(); area.classList.add('is-dragover'); });
    area.addEventListener('dragleave', () => area.classList.remove('is-dragover'));
    area.addEventListener('drop', async (e) => {
      e.preventDefault();
      area.classList.remove('is-dragover');
      const file = e.dataTransfer?.files?.[0];
      if (!file) return;
      area.value = extractShareToken(await file.text());
      toast(`Extracted share from ${file.name}.`);
    });
  });
}

async function copyToClipboard(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text);
    toast(successMsg);
  } catch {
    toast('Clipboard permission unavailable in this context.', 'error');
  }
}

function wireDropzone() {
  const zone = $('#vault-dropzone');
  if (!zone) return;
  zone.addEventListener('click', () => selectFiles());
  zone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectFiles(); }
  });
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('is-dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('is-dragover'));
  zone.addEventListener('drop', async (e) => {
    e.preventDefault();
    zone.classList.remove('is-dragover');
    const files = [...(e.dataTransfer?.files || [])];
    if (files.length) await addFiles(files);
  });
}

function go(view) {
  currentView = view;
  render();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function showModal(title, description, inner, submitLabel, submitAction, { wide = false } = {}) {
  closePreviewUrl();
  $('#modal-root').innerHTML = `
    <div class="modal-backdrop" data-action="close-modal">
      <form class="modal ${wide ? 'modal-wide' : ''}" id="active-modal">
        <div class="modal-head">
          <h2>${title}</h2>
          <button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button>
        </div>
        ${description ? `<p>${description}</p>` : ''}
        ${inner}
        ${submitLabel ? `<div class="modal-actions"><button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button><button type="submit" class="btn btn-primary">${submitLabel}</button></div>` : `<div class="modal-actions"><button type="button" class="btn btn-primary" data-action="close-modal">Done</button></div>`}
      </form>
    </div>
  `;
  $('#active-modal').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submitAction && actions[submitAction]) await actions[submitAction]();
  });
}

function showConfirmModal(title, message, confirmLabel, onConfirm, danger = false) {
  closePreviewUrl();
  $('#modal-root').innerHTML = `
    <div class="modal-backdrop" data-action="close-modal">
      <div class="modal" id="confirm-modal" role="alertdialog" aria-modal="true">
        <div class="modal-head">
          <h2>${escapeHtml(title)}</h2>
          <button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button>
        </div>
        <p>${escapeHtml(message)}</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
          <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="confirm-modal-ok">${escapeHtml(confirmLabel)}</button>
        </div>
      </div>
    </div>
  `;
  $('#confirm-modal-ok').addEventListener('click', async () => {
    closeModal();
    await onConfirm();
  });
}

function closePreviewUrl() {
  if (previewObjectUrl) {
    URL.revokeObjectURL(previewObjectUrl);
    previewObjectUrl = null;
  }
}

function closeModal() {
  closePreviewUrl();
  $('#modal-root').innerHTML = '';
}

function downloadText(filename, content, mime = 'text/plain') {
  const url = URL.createObjectURL(new Blob([content], { type: `${mime};charset=utf-8` }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function lock() {
  vaultKey = null;
  recoveredRawKey = null;
  memoryItems = [];
  guardians = [];
  wishes = [];
  contacts = [];
  auditLog = [];
  ownerDisplayName = 'Vault Owner';
  lastIntegrityMessage = '';
  closeModal();
  updateProfile(authUser);
  showSetup();
}

async function setupGuardianModal() {
  const prefill = (idx, field) => escapeHtml(guardians[idx]?.[field] || '');
  showModal(
    'Create guardian shares',
    'Confirm your vault passphrase, then add three trusted people. Their details and delivery statuses are encrypted locally.',
    `
      <div class="notice notice-blue">Any two of the three shares reconstruct your vault key. Deliver each share privately via separate channels.</div>
      <label class="field-label" for="guardian-passphrase">Confirm your vault passphrase</label>
      ${passWrap('guardian-passphrase', '<input class="input" id="guardian-passphrase" type="password" required autocomplete="current-password" placeholder="Enter your vault passphrase">')}
      <div class="guardian-manage">
        ${[0, 1, 2].map((i) => `
          <div class="card">
            <label class="field-label">Guardian ${i + 1} name</label>
            <input class="input guardian-name-input" maxlength="70" required value="${prefill(i, 'name')}" placeholder="Trusted person ${i + 1}">
            <label class="field-label">Relationship / role (optional)</label>
            <input class="input guardian-role-input" maxlength="60" value="${prefill(i, 'role')}" placeholder="e.g., Partner, Sibling, Attorney">
            <label class="field-label">Email (optional)</label>
            <input class="input guardian-email-input" type="email" maxlength="160" value="${prefill(i, 'email')}" placeholder="name@example.com">
          </div>
        `).join('')}
      </div>
      <p class="field-help">Regenerating shares invalidates all previously downloaded share files.</p>
    `,
    'Create 3 recovery shares',
    'create-guardians',
    { wide: true }
  );
}

function addNoteModal(prefill = null) {
  const catOptions = ['Personal note', 'Financial & Legal', 'Medical & Wishes'].map((cat) => `<option value="${escapeHtml(cat)}" ${prefill?.category === cat ? 'selected' : ''}>${escapeHtml(cat)}</option>`).join('');
  showModal(
    prefill ? `Template: ${escapeHtml(prefill.title)}` : 'Write a private note',
    'Notes are encrypted with AES-256-GCM on this device just like files.',
    `
      <div class="form-row">
        <div>
          <label class="field-label" for="note-title">Note title</label>
          <input class="input" id="note-title" maxlength="100" required value="${escapeHtml(prefill?.title || '')}" placeholder="A note for your family">
        </div>
        <div>
          <label class="field-label" for="note-category">Category</label>
          <select class="input" id="note-category">${catOptions}</select>
        </div>
      </div>
      <label class="field-label" for="note-content">Your note</label>
      <textarea class="textarea note-content" id="note-content" maxlength="20000" required placeholder="Write what you want your trusted people to know…">${escapeHtml(prefill?.body || '')}</textarea>
      <p class="field-help">Title, category, and text are encrypted locally before saving.</p>
    `,
    'Encrypt and save note',
    'save-note',
    { wide: true }
  );
}

async function selectFiles() {
  const input = $('#file-input');
  if (!input) {
    go('vault');
    setTimeout(() => $('#file-input')?.click(), 0);
    return;
  }
  input.onchange = async () => {
    const files = [...input.files];
    if (files.length) await addFiles(files);
    input.value = '';
  };
  input.click();
}

async function addFiles(files) {
  try {
    let total = getUsage();
    let added = 0;
    for (const file of files) {
      if (file.size > MAX_FILE) { toast(`${file.name} exceeds the 25 MB per-file limit.`, 'error'); continue; }
      if (total + file.size > MAX_TOTAL) { toast('This browser vault has reached its 100 MB storage limit.', 'error'); break; }
      const encrypted = await encryptBytes(await file.arrayBuffer(), vaultKey);
      const category = file.type.startsWith('image/') ? 'Image' : file.type === 'application/pdf' ? 'PDF' : 'File';
      const metadata = await encryptText(JSON.stringify({ name: file.name, size: file.size, mime: file.type || 'application/octet-stream', kind: 'file', category, createdAt: new Date().toISOString() }), vaultKey);
      await dbPut({ id: crypto.randomUUID(), iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
      markBackupStale();
      total += file.size;
      added++;
    }
    if (added > 0) {
      await recordAudit('Files encrypted & saved', `${added} ${added === 1 ? 'file' : 'files'} added to vault`);
      await hydrateEncryptedState();
      render();
      toast(`${added} ${added === 1 ? 'file' : 'files'} encrypted and saved locally.`);
    }
  } catch (error) {
    toast(error.message || 'Could not save these files.', 'error');
  }
}

async function previewItem(id) {
  const item = memoryItems.find((entry) => entry.id === id);
  if (!item) return;
  try {
    const bytes = await decryptBytes(item.ciphertext, item.iv, vaultKey);
    if (item.kind === 'note') {
      const parsed = JSON.parse(new TextDecoder().decode(bytes));
      const catOptions = ['Personal note', 'Financial & Legal', 'Medical & Wishes'].map((cat) => `<option value="${escapeHtml(cat)}" ${item.category === cat ? 'selected' : ''}>${escapeHtml(cat)}</option>`).join('');
      showModal(
        'View & edit encrypted note',
        `Saved ${formatDate(item.createdAt)} · ${formatBytes(item.size)}`,
        `
          <input type="hidden" id="edit-note-id" value="${escapeHtml(item.id)}">
          <div class="form-row">
            <div>
              <label class="field-label" for="edit-note-title">Note title</label>
              <input class="input" id="edit-note-title" maxlength="100" required value="${escapeHtml(item.name)}">
            </div>
            <div>
              <label class="field-label" for="edit-note-category">Category</label>
              <select class="input" id="edit-note-category">${catOptions}</select>
            </div>
          </div>
          <label class="field-label" for="edit-note-content">Encrypted contents</label>
          <textarea class="textarea note-content" id="edit-note-content" maxlength="20000" required>${escapeHtml(parsed.content || '')}</textarea>
          <div style="margin-top:10px;display:flex;gap:8px">
            <button type="button" class="btn btn-secondary btn-compact" data-action="download" data-id="${escapeHtml(item.id)}">Download .txt</button>
          </div>
        `,
        'Save encrypted changes',
        'update-note',
        { wide: true }
      );
      return;
    }

    const guidanceNoteHtml = item.guidanceNote ? `<div class="notice notice-blue" style="margin-bottom:12px"><strong>Guidance note:</strong> ${escapeHtml(item.guidanceNote)}</div>` : '';

    if (item.mime?.startsWith('image/')) {
      const blob = new Blob([bytes], { type: item.mime });
      previewObjectUrl = URL.createObjectURL(blob);
      showModal(
        escapeHtml(item.name),
        `${escapeHtml(item.category || 'Image')} · ${formatBytes(item.size)} · Decrypted in memory only`,
        `${guidanceNoteHtml}<div class="preview-stage"><img src="${previewObjectUrl}" alt="${escapeHtml(item.name)}" referrerpolicy="no-referrer"></div><div style="margin-top:12px"><button type="button" class="btn btn-secondary" data-action="download" data-id="${escapeHtml(item.id)}">Download file</button></div>`,
        '',
        '',
        { wide: true }
      );
      return;
    }

    if (item.mime === 'application/pdf') {
      const blob = new Blob([bytes], { type: 'application/pdf' });
      previewObjectUrl = URL.createObjectURL(blob);
      showModal(
        escapeHtml(item.name),
        `PDF · ${formatBytes(item.size)} · Decrypted in memory only`,
        `${guidanceNoteHtml}<iframe class="pdf-preview" src="${previewObjectUrl}" title="${escapeHtml(item.name)}"></iframe><div style="margin-top:12px"><button type="button" class="btn btn-secondary" data-action="download" data-id="${escapeHtml(item.id)}">Download PDF</button></div>`,
        '',
        '',
        { wide: true }
      );
      return;
    }

    if (item.mime?.startsWith('text/') || item.name.toLowerCase().endsWith('.txt') || item.name.toLowerCase().endsWith('.json') || item.name.toLowerCase().endsWith('.md')) {
      const text = new TextDecoder().decode(bytes);
      showModal(
        escapeHtml(item.name),
        `${escapeHtml(item.category || 'File')} · ${formatBytes(item.size)} · Decrypted preview`,
        `${guidanceNoteHtml}<pre class="text-preview">${escapeHtml(text.slice(0, 30000))}</pre><div style="margin-top:12px"><button type="button" class="btn btn-secondary" data-action="download" data-id="${escapeHtml(item.id)}">Download file</button></div>`,
        '',
        '',
        { wide: true }
      );
      return;
    }

    await downloadItem(id);
  } catch (error) {
    toast(error.message || 'Could not decrypt this item.', 'error');
  }
}

function editMetaModal(id) {
  const item = memoryItems.find((entry) => entry.id === id);
  if (!item) return;
  const catOptions = CATEGORIES.filter((c) => c !== 'All').map((cat) => `<option value="${escapeHtml(cat)}" ${item.category === cat ? 'selected' : ''}>${escapeHtml(cat)}</option>`).join('');
  showModal(
    'Edit keepsake details',
    'Rename this item, assign a category, or attach a short encrypted note explaining why it matters.',
    `
      <input type="hidden" id="meta-item-id" value="${escapeHtml(item.id)}">
      <label class="field-label" for="meta-item-name">Title</label>
      <input class="input" id="meta-item-name" maxlength="120" required value="${escapeHtml(item.name)}">
      <label class="field-label" for="meta-item-category">Category</label>
      <select class="input" id="meta-item-category">${catOptions}</select>
      <label class="field-label" for="meta-item-guidance">Family guidance note (encrypted, optional)</label>
      <textarea class="textarea" id="meta-item-guidance" maxlength="400" placeholder="e.g., Original signed copy is in the blue study binder">${escapeHtml(item.guidanceNote || '')}</textarea>
      <label class="check-row" style="margin-top:12px">
        <input type="checkbox" id="meta-item-pinned" ${item.pinned ? 'checked' : ''}>
        <span>Pin as essential keepsake on Overview</span>
      </label>
    `,
    'Save details',
    'save-meta'
  );
}

async function downloadItem(id) {
  const item = memoryItems.find((entry) => entry.id === id);
  if (!item) return;
  const bytes = await decryptBytes(item.ciphertext, item.iv, vaultKey);
  const content = item.kind === 'note' ? JSON.parse(new TextDecoder().decode(bytes)).content : bytes;
  const filename = item.kind === 'note' && !item.name.toLowerCase().endsWith('.txt') ? `${item.name}.txt` : item.name;
  const blob = new Blob([content], { type: item.mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

async function saveNote() {
  try {
    const name = $('#note-title').value.trim();
    const category = $('#note-category')?.value || 'Personal note';
    const content = $('#note-content').value;
    if (!name || !content.trim()) { toast('Add a title and note text first.', 'error'); return; }
    const plaintext = JSON.stringify({ content });
    const bytes = new TextEncoder().encode(plaintext);
    const size = new TextEncoder().encode(content).byteLength;
    if (size > 250_000) { toast('This note is larger than the supported limit.', 'error'); return; }
    if (getUsage() + size > MAX_TOTAL) { toast('This browser vault has reached its 100 MB storage limit.', 'error'); return; }
    const encrypted = await encryptBytes(bytes, vaultKey);
    const metadata = await encryptText(JSON.stringify({ name, size, mime: 'text/plain', kind: 'note', category, createdAt: new Date().toISOString() }), vaultKey);
    await dbPut({ id: crypto.randomUUID(), iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
    markBackupStale();
    await recordAudit('Encrypted note saved', name);
    await hydrateEncryptedState();
    closeModal();
    render();
    toast('Your note was encrypted and saved in this browser.');
  } catch (error) {
    toast(error.message || 'Could not save your note.', 'error');
  }
}

async function updateNote() {
  try {
    const id = $('#edit-note-id').value;
    const item = memoryItems.find((entry) => entry.id === id);
    if (!item) return;
    const name = $('#edit-note-title').value.trim();
    const category = $('#edit-note-category').value;
    const content = $('#edit-note-content').value;
    if (!name || !content.trim()) { toast('Title and note text cannot be empty.', 'error'); return; }
    const bytes = new TextEncoder().encode(JSON.stringify({ content }));
    const size = new TextEncoder().encode(content).byteLength;
    const encrypted = await encryptBytes(bytes, vaultKey);
    const metadata = await encryptText(JSON.stringify({ name, size, mime: 'text/plain', kind: 'note', category, pinned: Boolean(item.pinned), guidanceNote: item.guidanceNote || '', createdAt: item.createdAt }), vaultKey);
    await dbPut({ id: item.id, iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
    markBackupStale();
    await recordAudit('Encrypted note updated', name);
    await hydrateEncryptedState();
    closeModal();
    render();
    toast('Note changes encrypted and saved.');
  } catch (error) {
    toast(error.message || 'Could not update this note.', 'error');
  }
}

async function downloadGuardianShare(index) {
  const guardian = guardians[index];
  if (!guardian?.share) return;
  downloadText(
    `kithkeep-guardian-${index + 1}.txt`,
    `KITHKEEP GUARDIAN RECOVERY SHARE\n\nVault ID: ${vaultIdentifier(descriptor)}\nOwner: ${ownerDisplayName}\nGuardian: ${guardian.name}${guardian.role ? ` (${guardian.role})` : ''}\nShare: ${guardian.share}\n\nKeep this file private and separate from the other guardian shares. Two distinct shares plus the encrypted Kithkeep JSON backup are required for recovery.\n`
  );
}

function printGuardianInstructionCard(index) {
  const guardian = guardians[index];
  if (!guardian) return;
  $('#print-root').innerHTML = `
    <div class="print-sheet">
      <div class="print-header">
        ${renderEmergencyBinderCrestSvg()}
        <div>
          <div class="eyebrow">Kithkeep Guardian Brief</div>
          <h1>Recovery Instructions for ${escapeHtml(guardian.name)}</h1>
          <p>Vault ID: ${escapeHtml(vaultIdentifier(descriptor))} · Prepared by ${escapeHtml(ownerDisplayName)}</p>
        </div>
      </div>
      <div class="print-section">
        <h2>Your role in this circle of trust</h2>
        <p>You have been entrusted with <strong>1 of 3 Shamir recovery shares</strong> for ${escapeHtml(ownerDisplayName)}’s encrypted Kithkeep vault${guardian.role ? ` (Role: ${escapeHtml(guardian.role)})` : ''}. A single share cannot unlock anything on its own. Keep your digital <code>.txt</code> share file separate from this printed sheet or sealed securely.</p>
      </div>
      <div class="print-section">
        <h2>How recovery works when needed</h2>
        <ol>
          <li>Obtain the encrypted Kithkeep backup file (<code>kithkeep-backup-*.json</code>) from ${escapeHtml(ownerDisplayName)}’s estate folder.</li>
          <li>Coordinate with <strong>one other guardian</strong> from the circle so two distinct shares are present.</li>
          <li>Open Kithkeep, choose <strong>Restore an encrypted backup</strong>, then open <strong>Recovery</strong> and load both share files.</li>
        </ol>
      </div>
      <div class="print-footer">Generated locally in Kithkeep · No secret share key is printed on this instruction sheet.</div>
    </div>
  `;
  window.print();
}

function openEmergencyBinderModal() {
  const wishSummary = summarizeWishes(wishes);
  const binderHtml = `
    <div class="binder-preview">
      <div class="print-header">
        ${renderEmergencyBinderCrestSvg()}
        <div>
          <div class="eyebrow">Emergency Binder Cover Sheet</div>
          <h3 style="margin:2px 0">${escapeHtml(ownerDisplayName)}’s Digital Legacy Map</h3>
          <small>Vault ID ${escapeHtml(vaultIdentifier(descriptor))} · Generated ${formatDate(new Date())}</small>
        </div>
      </div>
      <div class="binder-grid">
        <div>
          <strong>Vault Summary (Redacted)</strong>
          <ul>
            <li>Encrypted keepsakes stored: ${memoryItems.length}</li>
            <li>Last backup exported: ${descriptor.backupAt ? formatDate(descriptor.backupAt) : 'Export recommended'}</li>
            <li>Legacy checklist: ${wishSummary.completed} of ${wishSummary.total} documented</li>
          </ul>
        </div>
        <div>
          <strong>Recovery Guardians (2 of 3 required)</strong>
          <ul>
            ${guardians.length ? guardians.map((g, i) => `<li>${i + 1}. ${escapeHtml(g.name)}${g.role ? ` (${escapeHtml(g.role)})` : ''}${g.email ? ` — ${escapeHtml(g.email)}` : ''}</li>`).join('') : '<li>Guardians not configured yet</li>'}
          </ul>
        </div>
      </div>
      <div style="margin-top:12px">
        <strong>Key Contacts &amp; Advisors</strong>
        <ul>
          ${contacts.length ? contacts.map((c) => `<li><strong>${escapeHtml(c.name)}</strong> (${escapeHtml(c.role || 'Contact')})${c.phone ? ` · ${escapeHtml(c.phone)}` : ''}${c.email ? ` · ${escapeHtml(c.email)}` : ''}</li>`).join('') : '<li>No emergency contacts listed yet</li>'}
        </ul>
      </div>
      <p class="field-help" style="margin-top:10px">For security, this cover sheet omits your passphrase, guardian share keys, and file contents.</p>
    </div>
    <div style="margin-top:14px;display:flex;gap:8px;justify-content:flex-end">
      <button type="button" class="btn btn-primary" id="print-binder-now">Print / Save as PDF</button>
    </div>
  `;
  showModal('Emergency binder cover sheet', 'Print this redacted overview and place it inside your physical estate binder alongside the location of your encrypted backup.', binderHtml, '', '', { wide: true });
  $('#print-binder-now').addEventListener('click', () => {
    $('#print-root').innerHTML = `<div class="print-sheet">${$('.binder-preview').innerHTML}<div class="print-footer">Kithkeep Emergency Binder · Store separately from guardian share files.</div></div>`;
    window.print();
  });
}

async function createGuardians() {
  const names = [...document.querySelectorAll('.guardian-name-input')].map((el) => el.value.trim());
  const roles = [...document.querySelectorAll('.guardian-role-input')].map((el) => el.value.trim());
  const emails = [...document.querySelectorAll('.guardian-email-input')].map((el) => el.value.trim());
  if (names.some((name) => !name)) { toast('Add a name for all three guardians.', 'error'); return; }
  try {
    const shares = await splitVaultKeyForGuardians($('#guardian-passphrase').value, descriptor, 3, 2);
    const next = names.map((name, index) => ({
      name,
      role: roles[index],
      email: emails[index],
      share: shares[index],
      delivered: false,
    }));
    const sealed = await encryptText(JSON.stringify(next), vaultKey);
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY));
    stored.guardians = sealed;
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(stored));
    descriptor = stored;
    delete descriptor.recoveryTestAt;
    markBackupStale();
    guardians = next;
    await recordAudit('Guardian shares generated', `3 shares created for ${names.join(', ')}`);
    closeModal();
    render();
    toast('Shares are ready. Download each file and distribute them privately.');
  } catch (error) {
    toast(error.message || 'Could not create recovery shares.', 'error');
  }
}

async function checkin() {
  descriptor.checkInAt = new Date().toISOString();
  descriptor.checkInCount = (descriptor.checkInCount || 0) + 1;
  storeDescriptor();
  await recordAudit('Check-in recorded', `Next reminder in ${descriptor.heartbeatDays} days`);
  render();
  toast('Your check-in reminder has been reset.');
}

function configureIntervalModal() {
  const choices = [7, 14, 30, 60, 90, 180];
  const options = choices.map((days) => `<option value="${days}" ${descriptor.heartbeatDays === days ? 'selected' : ''}>Every ${days} days</option>`).join('');
  showModal(
    'Choose your reminder interval',
    'This updates the reminder date displayed in your local vault.',
    `<label class="field-label" for="heartbeat-days">Check-in reminder</label><select id="heartbeat-days" class="input">${options}</select><p class="field-help">You can adjust your cadence at any time.</p>`,
    'Save reminder',
    'save-interval'
  );
}

async function exportBackup() {
  try {
    descriptor.backupAt = new Date().toISOString();
    await recordAudit('Encrypted backup exported', `${memoryItems.length} encrypted items included`);
    const all = await dbAll();
    const backup = {
      product: 'Kithkeep local vault',
      version: 1,
      exportedAt: new Date().toISOString(),
      descriptor,
      encryptedItems: all.map((item) => ({ ...item, ciphertext: bytesToBase64(item.ciphertext) })),
    };
    downloadText(`kithkeep-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(backup), 'application/json');
    render();
    toast('Encrypted backup exported. Store it somewhere safe.');
  } catch (error) {
    toast(error.message || 'Backup export failed.', 'error');
  }
}

async function restoreBackup(file) {
  try {
    if (file.size > 150 * 1024 * 1024) throw new Error('Backup is larger than 150 MB.');
    const backup = JSON.parse(await file.text());
    if (backup.product !== 'Kithkeep local vault' || backup.version !== 1 || !backup.descriptor || !Array.isArray(backup.encryptedItems) || backup.encryptedItems.length > 500) {
      throw new Error('This is not a supported Kithkeep backup.');
    }
    validateDescriptor(backup.descriptor);
    const ids = new Set();
    const items = backup.encryptedItems.map((item) => {
      if (typeof item.id !== 'string' || ids.has(item.id) || typeof item.iv !== 'string' || !item.metadata || typeof item.ciphertext !== 'string') {
        throw new Error('This backup contains an invalid item.');
      }
      ids.add(item.id);
      const ciphertext = base64ToBytes(item.ciphertext);
      if (ciphertext.byteLength > MAX_FILE + 16) throw new Error('This backup contains a file larger than the supported limit.');
      return { id: item.id, iv: item.iv, metadata: item.metadata, ciphertext: ciphertext.buffer };
    });
    await dbReplace(items);
    descriptor = backup.descriptor;
    storeDescriptor();
    lock();
    toast('Backup restored. Unlock it with the original passphrase or recover with two guardian shares.');
  } catch (error) {
    toast(error.message || 'Could not restore this backup.', 'error');
  }
}

async function readShares() {
  const typed = [$('#share-one')?.value.trim(), $('#share-two')?.value.trim()].filter(Boolean).map(extractShareToken);
  const files = [...($('#share-files')?.files || [])];
  const fromFiles = (await Promise.all(files.map((file) => file.text()))).map(extractShareToken);
  const all = typed.length === 2 ? typed : [...typed, ...fromFiles].filter(Boolean);
  if (all.length !== 2) throw new Error('Enter or select exactly two distinct guardian shares.');
  return all;
}

async function verifyRecoveredKey(key) {
  let verified = 0;
  for (const item of await dbAll()) {
    await decryptText(item.metadata, key);
    verified++;
  }
  if (descriptor?.guardians) { await decryptText(descriptor.guardians, key); verified++; }
  if (descriptor?.legacyPlan) { await decryptText(descriptor.legacyPlan, key); verified++; }
  if (!verified) throw new Error('No encrypted vault data exists yet to verify these shares against. Save a note or set up guardians first.');
}

async function recover(testOnly) {
  const result = $('#recovery-result');
  try {
    const shares = await readShares();
    const raw = combineShares(shares);
    const key = await importRawKey(raw);
    await verifyRecoveredKey(key);
    if (testOnly) {
      descriptor.recoveryTestAt = new Date().toISOString();
      storeDescriptor();
      if (vaultKey) await recordAudit('Recovery rehearsal passed', 'Two guardian shares verified locally');
      if (result) {
        result.textContent = 'These shares reconstructed the key for this vault. The rehearsal changed no files.';
        result.style.color = '#236c57';
      }
      render();
      return;
    }
    vaultKey = key;
    recoveredRawKey = raw;
    await hydrateEncryptedState();
    await recordAudit('Vault recovered via guardian shares', 'Access reconstructed locally');
    closeModal();
    go('overview');
    toast('Vault recovered. Set a new passphrase to keep access on this device.');
    showModal(
      'Set a new vault passphrase',
      'You recovered access with your guardian shares. Create a new passphrase so this vault can be unlocked normally again.',
      `
        <label class="field-label" for="recovery-new-pass">New passphrase</label>
        ${passWrap('recovery-new-pass', '<input class="input" id="recovery-new-pass" type="password" minlength="12" required placeholder="At least 12 characters">')}
        <label class="field-label" for="recovery-confirm-pass">Confirm new passphrase</label>
        ${passWrap('recovery-confirm-pass', '<input class="input" id="recovery-confirm-pass" type="password" minlength="12" required placeholder="Enter it once more">')}
        <p id="recovery-reset-error" class="field-help" role="alert" style="color:#a44c3c"></p>
      `,
      'Save new passphrase',
      'save-recovery-passphrase'
    );
  } catch (error) {
    if (result) {
      result.textContent = error.message || 'Could not recover this vault.';
      result.style.color = '#a44c3c';
    } else {
      toast(error.message || 'Recovery failed.', 'error');
    }
  }
}

function openContactModal(editIndex = null) {
  const existing = editIndex !== null ? contacts[editIndex] : null;
  showModal(
    existing ? 'Edit trusted contact' : 'Add trusted contact or advisor',
    'Store details for your executor, estate attorney, physician, or family contact—encrypted inside your vault.',
    `
      <input type="hidden" id="contact-index" value="${editIndex !== null ? editIndex : ''}">
      <div class="form-row">
        <div>
          <label class="field-label" for="contact-name">Full name</label>
          <input class="input" id="contact-name" maxlength="80" required value="${escapeHtml(existing?.name || '')}" placeholder="e.g., Sarah Jenkins">
        </div>
        <div>
          <label class="field-label" for="contact-role">Role / relationship</label>
          <input class="input" id="contact-role" maxlength="60" required value="${escapeHtml(existing?.role || '')}" placeholder="e.g., Estate Attorney, Executor">
        </div>
      </div>
      <div class="form-row">
        <div>
          <label class="field-label" for="contact-phone">Phone (optional)</label>
          <input class="input" id="contact-phone" maxlength="40" value="${escapeHtml(existing?.phone || '')}" placeholder="+1 (555) 010-2000">
        </div>
        <div>
          <label class="field-label" for="contact-email">Email (optional)</label>
          <input class="input" id="contact-email" type="email" maxlength="120" value="${escapeHtml(existing?.email || '')}" placeholder="sarah@firm.com">
        </div>
      </div>
      <label class="field-label" for="contact-notes">Instructions / office address</label>
      <textarea class="textarea" id="contact-notes" maxlength="600" placeholder="Where documents are filed or when to reach out…">${escapeHtml(existing?.notes || '')}</textarea>
    `,
    existing ? 'Save contact' : 'Encrypt & add contact',
    'save-contact'
  );
}

const actions = {
  'add-file': selectFiles,
  'add-note': () => addNoteModal(),
  'save-note': saveNote,
  'update-note': updateNote,
  'use-template': (el) => {
    const tpl = LEGACY_TEMPLATES.find((t) => t.id === el.dataset.id);
    if (tpl) addNoteModal(tpl);
  },
  'set-category': (el) => {
    currentCategory = el.dataset.category || 'All';
    render();
  },
  preview: (el) => previewItem(el.dataset.id),
  'edit-meta': (el) => editMetaModal(el.dataset.id),
  'save-meta': async () => {
    const id = $('#meta-item-id').value;
    const item = memoryItems.find((entry) => entry.id === id);
    if (!item) return;
    const name = $('#meta-item-name').value.trim();
    const category = $('#meta-item-category').value;
    const guidanceNote = $('#meta-item-guidance')?.value.trim() || '';
    const pinned = Boolean($('#meta-item-pinned')?.checked);
    if (!name) { toast('Title cannot be empty.', 'error'); return; }
    const metadata = await encryptText(JSON.stringify({ name, size: item.size, mime: item.mime, kind: item.kind, category, pinned, guidanceNote, createdAt: item.createdAt }), vaultKey);
    await dbPut({ id: item.id, iv: item.iv, ciphertext: item.ciphertext, metadata });
    markBackupStale();
    await recordAudit('Item details updated', `${name} (${category})`);
    await hydrateEncryptedState();
    closeModal();
    render();
    toast('Keepsake details updated.');
  },
  'toggle-pin': async (el) => {
    const item = memoryItems.find((entry) => entry.id === el.dataset.id);
    if (!item) return;
    const nextPinned = !item.pinned;
    const metadata = await encryptText(JSON.stringify({
      name: item.name,
      size: item.size,
      mime: item.mime,
      kind: item.kind,
      category: item.category || 'File',
      pinned: nextPinned,
      guidanceNote: item.guidanceNote || '',
      createdAt: item.createdAt,
    }), vaultKey);
    await dbPut({ id: item.id, iv: item.iv, ciphertext: item.ciphertext, metadata });
    markBackupStale();
    await recordAudit(nextPinned ? 'Keepsake pinned' : 'Keepsake unpinned', item.name);
    await hydrateEncryptedState();
    render();
    toast(nextPinned ? `Pinned “${item.name}” to Overview.` : `Unpinned “${item.name}”.`);
  },
  download: async (el) => downloadItem(el.dataset.id),
  delete: (el) => {
    const item = memoryItems.find((entry) => entry.id === el.dataset.id);
    if (!item) return;
    showConfirmModal(
      'Remove keepsake?',
      `Remove “${item.name}” from this browser vault? This cannot be undone unless it is included in a saved backup.`,
      'Remove item',
      async () => {
        await dbDelete(item.id);
        markBackupStale();
        await recordAudit('Item removed', item.name);
        await hydrateEncryptedState();
        render();
        toast('Item removed from this browser.');
      },
      true
    );
  },
  'setup-guardians': setupGuardianModal,
  'create-guardians': createGuardians,
  'download-share': async (el) => downloadGuardianShare(Number(el.dataset.id)),
  'print-guardian-card': (el) => printGuardianInstructionCard(Number(el.dataset.id)),
  'toggle-delivered': async (el) => {
    const index = Number(el.dataset.id);
    if (!guardians[index]) return;
    guardians[index].delivered = !guardians[index].delivered;
    descriptor.guardians = await encryptText(JSON.stringify(guardians), vaultKey);
    storeDescriptor();
    await recordAudit('Guardian delivery updated', `${guardians[index].name}: ${guardians[index].delivered ? 'delivered' : 'pending'}`);
    render();
    toast(guardians[index].delivered ? `Marked ${guardians[index].name}'s share as delivered.` : 'Marked share delivery as pending.');
  },
  'toggle-wish': async (el) => {
    const id = el.dataset.id;
    const next = mergeWishes(wishes).map((w) => w.id === id ? { ...w, done: !w.done, updatedAt: new Date().toISOString() } : w);
    await persistEncryptedSections({ nextWishes: next });
    await recordAudit('Legacy wish updated', next.find((w) => w.id === id)?.title || 'Checklist item');
    updateNavCounters();
    render();
  },
  'edit-wish': (el) => {
    const wish = mergeWishes(wishes).find((w) => w.id === el.dataset.id);
    if (!wish) return;
    showModal(
      escapeHtml(wish.title),
      escapeHtml(wish.detail),
      `
        <input type="hidden" id="wish-id" value="${escapeHtml(wish.id)}">
        <label class="field-label" for="wish-note">Encrypted guidance note</label>
        <textarea class="textarea" id="wish-note" maxlength="1200" placeholder="Add specific locations, instructions, or context for your loved ones…">${escapeHtml(wish.note || '')}</textarea>
      `,
      'Save note',
      'save-wish'
    );
  },
  'save-wish': async () => {
    const id = $('#wish-id').value;
    const note = $('#wish-note').value.trim();
    const next = mergeWishes(wishes).map((w) => w.id === id ? { ...w, note, done: note ? true : w.done, updatedAt: new Date().toISOString() } : w);
    await persistEncryptedSections({ nextWishes: next });
    await recordAudit('Legacy note updated', next.find((w) => w.id === id)?.title || 'Wish note');
    closeModal();
    updateNavCounters();
    render();
    toast('Legacy guidance note encrypted and saved.');
  },
  'add-contact': () => openContactModal(null),
  'edit-contact': (el) => openContactModal(Number(el.dataset.id)),
  'save-contact': async () => {
    const idxRaw = $('#contact-index').value;
    const contact = {
      name: $('#contact-name').value.trim(),
      role: $('#contact-role').value.trim(),
      phone: $('#contact-phone').value.trim(),
      email: $('#contact-email').value.trim(),
      notes: $('#contact-notes').value.trim(),
    };
    if (!contact.name || !contact.role) { toast('Name and role are required.', 'error'); return; }
    const next = [...contacts];
    if (idxRaw !== '') next[Number(idxRaw)] = contact;
    else next.push(contact);
    await persistEncryptedSections({ nextContacts: next });
    await recordAudit(idxRaw !== '' ? 'Contact updated' : 'Contact added', `${contact.name} (${contact.role})`);
    closeModal();
    render();
    toast('Trusted contact encrypted and saved.');
  },
  'delete-contact': (el) => {
    const idx = Number(el.dataset.id);
    const target = contacts[idx];
    if (!target) return;
    showConfirmModal(
      'Remove contact?',
      `Remove ${target.name} (${target.role}) from your encrypted directory?`,
      'Remove contact',
      async () => {
        const next = contacts.filter((_, i) => i !== idx);
        await persistEncryptedSections({ nextContacts: next });
        await recordAudit('Contact removed', target.name);
        render();
        toast('Contact removed.');
      },
      true
    );
  },
  'open-binder': openEmergencyBinderModal,
  'open-guide': () => showModal('Kithkeep visual field guide', 'A complete walkthrough of how your vault, legacy plan, guardians, and cryptography work together.', renderFieldGuideHtml(), '', '', { wide: true }),
  'open-change-passphrase': () => {
    showModal(
      'Change vault passphrase',
      'Re-wrap your vault key with a new passphrase. Existing encrypted files and guardian shares remain valid.',
      `
        <label class="field-label" for="cp-current">Current passphrase</label>
        ${passWrap('cp-current', '<input class="input" id="cp-current" type="password" required autocomplete="current-password" placeholder="Enter current passphrase">')}
        <label class="field-label" for="cp-next">New passphrase</label>
        ${passWrap('cp-next', '<input class="input" id="cp-next" type="password" minlength="12" required autocomplete="new-password" placeholder="At least 12 characters">')}
        <div id="cp-strength" class="strength-box"><div class="strength-bar"><span data-score="0"></span></div><small class="field-help">Use at least 12 characters.</small></div>
        <label class="field-label" for="cp-confirm">Confirm new passphrase</label>
        ${passWrap('cp-confirm', '<input class="input" id="cp-confirm" type="password" minlength="12" required autocomplete="new-password" placeholder="Enter it once more">')}
        <p id="cp-error" class="field-help" role="alert" style="color:#a44c3c"></p>
      `,
      'Update passphrase',
      'change-passphrase'
    );
  },
  'load-sample-pack': async () => {
    try {
      for (const note of SAMPLE_LEGACY_PACK.notes) {
        const bytes = new TextEncoder().encode(JSON.stringify({ content: note.content }));
        const size = new TextEncoder().encode(note.content).byteLength;
        const encrypted = await encryptBytes(bytes, vaultKey);
        const metadata = await encryptText(JSON.stringify({
          name: note.title,
          size,
          mime: 'text/plain',
          kind: 'note',
          category: note.category,
          pinned: Boolean(note.pinned),
          guidanceNote: note.pinned ? 'Start with this welcome orientation letter.' : '',
          createdAt: new Date().toISOString(),
        }), vaultKey);
        await dbPut({ id: crypto.randomUUID(), iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
      }
      const nextContacts = contacts.length ? contacts : [...SAMPLE_LEGACY_PACK.contacts];
      await persistEncryptedSections({ nextContacts });
      markBackupStale();
      await recordAudit('Sample legacy pack loaded', 'Added 2 encrypted sample notes and advisor contacts');
      await hydrateEncryptedState();
      render();
      toast('Sample encrypted notes and contacts added to your vault.');
    } catch (error) {
      toast(error.message || 'Could not load sample pack.', 'error');
    }
  },
  'inspect-backup': () => {
    showModal(
      'Inspect encrypted backup',
      'Select any Kithkeep .json backup file to inspect its Vault ID, item count, and included sections without changing your current vault.',
      `
        <label class="field-label" for="inspect-backup-input">Choose backup file (.json)</label>
        <input class="input" id="inspect-backup-input" type="file" accept="application/json,.json">
        <div id="inspect-backup-result" style="margin-top:14px"></div>
      `,
      '',
      ''
    );
  },
  'change-passphrase': async () => {
    const current = $('#cp-current').value;
    const nextPass = $('#cp-next').value;
    const confirmPass = $('#cp-confirm').value;
    const err = $('#cp-error');
    if (nextPass.length < 12) { err.textContent = 'New passphrase must be at least 12 characters.'; return; }
    if (nextPass !== confirmPass) { err.textContent = 'New passphrases do not match.'; return; }
    try {
      const updated = await rewrapVaultKeyWithCurrentPassword(current, nextPass, descriptor);
      Object.assign(descriptor, updated);
      markBackupStale();
      await recordAudit('Vault passphrase changed', 'Key re-wrapped with fresh PBKDF2 salt');
      closeModal();
      render();
      toast('Vault passphrase updated. Export a fresh backup for your records.');
    } catch (exception) {
      err.textContent = exception.name === 'OperationError' ? 'Current passphrase was incorrect.' : (exception.message || 'Could not update passphrase.');
    }
  },
  'verify-integrity': async () => {
    try {
      const records = await dbAll();
      for (const item of records) {
        await decryptText(item.metadata, vaultKey);
        await decryptBytes(item.ciphertext, item.iv, vaultKey);
      }
      if (descriptor.guardians) await decryptText(descriptor.guardians, vaultKey);
      if (descriptor.legacyPlan) await decryptText(descriptor.legacyPlan, vaultKey);
      if (descriptor.contacts) await decryptText(descriptor.contacts, vaultKey);
      lastIntegrityMessage = `Verified ${records.length} encrypted file records and all encrypted plan sections (${formatDateTime(new Date())}).`;
      await recordAudit('Integrity check passed', `${records.length} records verified`);
      render();
      toast('All encrypted vault records verified cleanly.');
    } catch {
      lastIntegrityMessage = 'Integrity check detected an unreadable record. Restore from a verified backup.';
      render();
      toast('One or more records could not be decrypted.', 'error');
    }
  },
  'open-wipe-vault': () => {
    showModal(
      'Erase local browser vault',
      'This permanently clears all encrypted items, guardians, and settings stored in this browser. Make sure you have exported an encrypted backup first.',
      `
        <div class="notice"><strong>Irreversible local action:</strong> Type <code>ERASE</code> below to confirm clearing this browser vault.</div>
        <label class="field-label" for="wipe-confirm-text">Confirmation</label>
        <input class="input" id="wipe-confirm-text" required placeholder="Type ERASE">
      `,
      'Erase browser vault',
      'wipe-vault'
    );
  },
  'wipe-vault': async () => {
    if ($('#wipe-confirm-text').value.trim() !== 'ERASE') {
      toast('Type ERASE exactly to confirm.', 'error');
      return;
    }
    await dbReplace([]);
    localStorage.removeItem(SETTINGS_KEY);
    lock();
    toast('Local browser vault erased.');
  },
  checkin,
  'configure-interval': configureIntervalModal,
  'save-interval': async () => {
    const days = Number($('#heartbeat-days').value);
    if (![7, 14, 30, 60, 90, 180].includes(days)) { toast('Choose one of the listed reminder intervals.', 'error'); return; }
    descriptor.heartbeatDays = days;
    storeDescriptor();
    await recordAudit('Reminder interval changed', `Set to every ${days} days`);
    closeModal();
    render();
    toast('Your reminder interval was updated.');
  },
  'save-auto-lock': async () => {
    const minutes = Number($('#auto-lock-setting').value);
    if (![5, 10, 15, 30].includes(minutes)) { toast('Choose a listed auto-lock period.', 'error'); return; }
    descriptor.autoLockMinutes = minutes;
    storeDescriptor();
    await recordAudit('Auto-lock updated', `Lock after ${minutes} minutes of inactivity`);
    render();
    toast('Automatic screen lock updated.');
  },
  recover: () => recover(false),
  'test-recovery': () => recover(true),
  'continue-local': () => { $('#modal-root').innerHTML = ''; showSetup(); },
  'clear-search': () => { searchTerm = ''; currentCategory = 'All'; render(); },
  'go-recovery': () => { $('#modal-root').innerHTML = ''; go('recovery'); },
  'restore-from-lock': () => $('#restore-input').click(),
  'save-recovery-passphrase': async () => {
    const password = $('#recovery-new-pass').value;
    const error = $('#recovery-reset-error');
    if (password.length < 12) { error.textContent = 'Choose a passphrase with at least 12 characters.'; return; }
    if (password !== $('#recovery-confirm-pass').value) { error.textContent = 'Those passphrases do not match.'; return; }
    try {
      const wrapping = await wrapRawVaultKey(password, recoveredRawKey);
      Object.assign(descriptor, wrapping);
      markBackupStale();
      storeDescriptor();
      recoveredRawKey = null;
      await recordAudit('Passphrase reset after recovery', 'Vault re-wrapped with new passphrase');
      closeModal();
      render();
      toast('New passphrase saved.');
    } catch (exception) {
      error.textContent = exception.message || 'Could not update your passphrase.';
    }
  },
  'toggle-pass-vis': (el) => {
    const input = document.getElementById(el.dataset.target);
    if (!input) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    el.textContent = show ? 'Hide' : 'Show';
    el.setAttribute('aria-pressed', show ? 'true' : 'false');
    el.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
  },
  'copy-vault-id': async () => {
    const id = vaultIdentifier(descriptor);
    await copyToClipboard(id, `Copied Vault ID ${id}.`);
  },
  'download-ics': () => {
    const ics = generateCheckinIcs(descriptor, ownerDisplayName);
    downloadText('kithkeep-checkin-reminder.ics', ics, 'text/calendar');
    toast('Calendar check-in reminder downloaded.');
  },
  'copy-share': async (el) => {
    const g = guardians[Number(el.dataset.id)];
    if (!g?.share) return;
    await copyToClipboard(g.share, `Copied ${g.name}'s recovery share code.`);
  },
  'copy-invite': async (el) => {
    const g = guardians[Number(el.dataset.id)];
    if (!g) return;
    const message = formatGuardianInviteMessage(g.name, ownerDisplayName, vaultIdentifier(descriptor));
    await copyToClipboard(message, `Copied polite invite message for ${g.name}.`);
  },
  'close-modal': closeModal,
  'export-backup': exportBackup,
};

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && ($('#active-modal') || $('#confirm-modal'))) {
    closeModal();
    return;
  }
  if (event.key === '/' && currentView === 'vault' && !$('#active-modal') && !$('#confirm-modal')) {
    const tag = event.target?.tagName;
    if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
      event.preventDefault();
      $('#file-search')?.focus();
    }
  }
});

document.addEventListener('click', async (event) => {
  const viewButton = event.target.closest('[data-view]');
  if (viewButton) { go(viewButton.dataset.view); return; }
  const actionButton = event.target.closest('[data-action]');
  if (actionButton) {
    const name = actionButton.dataset.action;
    if (name === 'close-modal' && actionButton.classList.contains('modal-backdrop') && event.target !== actionButton) {
      return;
    }
    if (actions[name]) {
      try { await actions[name](actionButton); }
      catch (error) { toast(error.message || 'Something went wrong.', 'error'); }
    }
    return;
  }
  if (event.target.id === 'backup-button') await exportBackup();
  if (event.target.id === 'restore-button') $('#restore-input').click();
  if (event.target.id === 'lock-button' || event.target.id === 'mobile-lock-button') lock();
  if (event.target.id === 'guide-button') await actions['open-guide']();
  if (event.target.id === 'google-signout' && authUser) {
    try {
      const response = await fetch('/auth/logout', { method: 'POST' });
      if (!response.ok) throw new Error('Could not end the Google session.');
      authUser = null;
      lock();
      updateProfile();
      showSignIn();
    } catch (error) {
      toast(error.message || 'Could not sign out.', 'error');
    }
  }
  if (event.target.id === 'help-button') {
    showModal(
      'About Kithkeep',
      'Kithkeep helps you prepare important files, legacy wishes, and a 2-of-3 guardian recovery plan using local Web Crypto encryption.',
      `<div class="notice">Files, notes, wishes, contacts, and guardian details are encrypted in your browser with AES-256-GCM before saving.</div><div class="field-help">Keep your passphrase, exported JSON backup, and individual guardian shares in separate places.</div><div style="margin-top:12px"><button type="button" class="btn btn-secondary" data-action="open-guide">Open visual field guide</button></div>`,
      '',
      ''
    );
  }
});

document.addEventListener('change', async (event) => {
  if (event.target.id === 'sort-select') {
    currentSort = event.target.value;
    render();
    return;
  }
  if (event.target.id === 'restore-input' && event.target.files?.[0]) {
    await restoreBackup(event.target.files[0]);
    event.target.value = '';
  }
  if (event.target.id === 'inspect-backup-input' && event.target.files?.[0]) {
    const out = $('#inspect-backup-result');
    try {
      const info = inspectBackupSummary(await event.target.files[0].text());
      out.innerHTML = `<div class="breakdown-list"><div class="breakdown-row"><span>Vault ID</span><strong class="tabular-nums">${escapeHtml(info.saltPrefix)}</strong></div><div class="breakdown-row"><span>Encrypted keepsakes</span><strong class="tabular-nums">${info.itemCount}</strong></div><div class="breakdown-row"><span>Exported at</span><strong class="tabular-nums">${info.exportedAt ? formatDateTime(info.exportedAt) : 'Unknown'}</strong></div><div class="breakdown-row"><span>Guardians included</span><strong>${info.hasGuardians ? 'Yes (encrypted)' : 'No'}</strong></div><div class="breakdown-row"><span>Legacy plan &amp; contacts</span><strong>${info.hasLegacyPlan || info.hasContacts ? 'Yes (encrypted)' : 'No'}</strong></div></div>`;
    } catch (error) {
      out.innerHTML = `<div class="notice">${escapeHtml(error.message || 'Could not inspect this file.')}</div>`;
    }
    return;
  }
  if (event.target.id === 'share-files' && event.target.files?.length) {
    try {
      const shares = (await Promise.all([...event.target.files].map((file) => file.text()))).map(extractShareToken);
      if (shares.length >= 1) $('#share-one').value = shares[0];
      if (shares.length >= 2) $('#share-two').value = shares[1];
      toast('Share codes extracted locally.');
    } catch {
      toast('Could not read share files.', 'error');
    }
  }
});

document.addEventListener('input', (event) => {
  if (event.target.id === 'passphrase' || event.target.id === 'cp-next') {
    const targetBox = event.target.id === 'passphrase' ? $('#passphrase-strength') : $('#cp-strength');
    if (!targetBox) return;
    const status = evaluatePassphraseStrength(event.target.value);
    const bar = targetBox.querySelector('.strength-bar span');
    const help = targetBox.querySelector('.field-help');
    if (bar) bar.dataset.score = String(status.score);
    if (help) help.textContent = `${status.label}: ${status.hint}`;
  }
});

document.addEventListener('submit', async (event) => {
  if (event.target.id === 'search-form') {
    event.preventDefault();
    searchTerm = $('#file-search').value.trim();
    render();
    return;
  }
  if (event.target.id !== 'unlock-form') return;
  event.preventDefault();
  const password = $('#passphrase').value;
  const isExisting = Boolean(localStorage.getItem(SETTINGS_KEY));
  const error = $('#unlock-error');
  error.textContent = '';
  try {
    if (!isExisting) {
      if (password.length < 12) throw new Error('Choose a passphrase with at least 12 characters.');
      if (password !== $('#confirm-passphrase').value) throw new Error('Those passphrases do not match.');
      const setup = await createVaultKeys(password);
      descriptor = setup.descriptor;
      if (authUser?.sub) descriptor.accountSub = authUser.sub;
      const ownerName = $('#owner-name').value.trim();
      if (ownerName) descriptor.owner = await encryptText(ownerName, setup.key);
      vaultKey = setup.key;
      storeDescriptor();
      await persistEncryptedSections({
        nextWishes: mergeWishes([]),
        nextContacts: [],
        nextAudit: appendAuditEntry([], 'Vault created', `Initialized local vault ${vaultIdentifier(descriptor)}`),
      });
      await hydrateEncryptedState();
      $('#modal-root').innerHTML = '';
      render();
      toast('Your private vault is ready.');
    } else {
      descriptor = validateDescriptor(JSON.parse(localStorage.getItem(SETTINGS_KEY)));
      if (descriptor.accountSub && (!authUser?.sub || descriptor.accountSub !== authUser.sub)) {
        throw new Error('This vault is linked to a different Google account. Sign in with the account that created it.');
      }
      vaultKey = await unlockVault(password, descriptor);
      if (authUser?.sub && !descriptor.accountSub) {
        descriptor.accountSub = authUser.sub;
        storeDescriptor();
      }
      await hydrateEncryptedState();
      await recordAudit('Vault unlocked', 'Opened with passphrase');
      $('#modal-root').innerHTML = '';
      render();
      toast('Your vault is unlocked.');
    }
  } catch (exception) {
    error.textContent = exception.name === 'OperationError'
      ? 'That passphrase could not unlock this vault. Try again or use your guardian shares.'
      : (exception.message || 'Could not open the vault.');
  }
});

if (!globalThis.crypto?.subtle || !('indexedDB' in globalThis)) {
  $('#modal-root').innerHTML = '<div class="unlock-screen"><div class="unlock-card"><h1>Open Kithkeep securely</h1><p>This browser needs Web Crypto and IndexedDB. Please open the app on localhost or HTTPS using a current browser.</p></div></div>';
} else {
  initializeAuth();
  installIdleLock({
    isUnlocked: () => Boolean(vaultKey),
    lock,
    getTimeoutMs: () => (descriptor?.autoLockMinutes || 15) * 60_000,
  });
}
