import { createVaultKeys, unlockVault, encryptBytes, decryptBytes, encryptText, decryptText, splitVaultKeyForGuardians, combineShares, importRawKey, wrapRawVaultKey, bytesToBase64, base64ToBytes } from './crypto.js';
import { renderSafetyPage } from './safety.js';
import { installIdleLock } from './session-lock.js';

const DB_NAME = 'kithkeep-local-vault';
const STORE = 'encrypted-items';
const SETTINGS_KEY = 'kithkeep.vault.v1';
const MAX_FILE = 25 * 1024 * 1024;
const MAX_TOTAL = 100 * 1024 * 1024;
let descriptor = null, vaultKey = null, recoveredRawKey = null, guardians = [], currentView = 'overview', memoryItems = [], currentSort = 'newest', searchTerm = '', googleEnabled = false, authUser = null;
const $ = (selector, root = document) => root.querySelector(selector);
const escapeHtml = (text = '') => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const formatBytes = (bytes) => bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
const formatDate = (date) => new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(date));
const toast = (message, kind = '') => { const el = document.createElement('div'); el.className = `toast ${kind}`; el.textContent = message; $('#toast-root').append(el); setTimeout(() => el.remove(), 3600); };
const openDb = () => new Promise((resolve, reject) => {
  const request = indexedDB.open(DB_NAME, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'id' });
  request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
});
async function dbAll() { const db = await openDb(); return new Promise((resolve, reject) => { const request = db.transaction(STORE).objectStore(STORE).getAll(); request.onsuccess = () => { db.close(); resolve(request.result); }; request.onerror = () => { db.close(); reject(request.error); }; }); }
async function dbPut(record) { const db = await openDb(); return new Promise((resolve, reject) => { const tx = db.transaction(STORE, 'readwrite'); tx.objectStore(STORE).put(record); tx.oncomplete = () => { db.close(); resolve(); }; tx.onerror = () => { db.close(); reject(tx.error); }; }); }
async function dbDelete(id) { const db = await openDb(); return new Promise((resolve, reject) => { const tx = db.transaction(STORE, 'readwrite'); tx.objectStore(STORE).delete(id); tx.oncomplete = () => { db.close(); resolve(); }; tx.onerror = () => { db.close(); reject(tx.error); }; }); }
async function dbReplace(items) { const db = await openDb(); return new Promise((resolve, reject) => { const tx = db.transaction(STORE, 'readwrite'), store = tx.objectStore(STORE); store.clear(); for (const item of items) store.put(item); tx.oncomplete = () => { db.close(); resolve(); }; tx.onerror = () => { db.close(); reject(tx.error); }; }); }
async function refreshItems() {
  const encrypted = await dbAll();
  memoryItems = await Promise.all(encrypted.map(async (item) => {
    const metadata = JSON.parse(await decryptText(item.metadata, vaultKey));
    return { ...item, ...metadata };
  }));
  memoryItems.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  $('#nav-file-count').textContent = String(memoryItems.length);
}
function getUsage() { return memoryItems.reduce((total, item) => total + item.size, 0); }
function storeDescriptor() { localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor)); }
function markBackupStale() { if (descriptor?.backupAt) { delete descriptor.backupAt; storeDescriptor(); } }
function checkinState() {
  const deadline = new Date(descriptor.checkInAt).getTime() + descriptor.heartbeatDays * 86400000;
  const days = Math.ceil((deadline - Date.now()) / 86400000);
  return { days: Math.max(0, days), deadline, percent: Math.max(4, Math.min(100, days / descriptor.heartbeatDays * 100)) };
}
function validateDescriptor(value) {
  const isHex = (input, length) => typeof input === 'string' && input.length === length && /^[0-9a-f]+$/i.test(input);
  if (!value || value.version !== 1 || !isHex(value.salt, 32) || !isHex(value.wrappingIv, 24) || !isHex(value.wrappedKey, 96) || value.iterations !== 600_000 || ![7, 14, 30, 60, 90, 180].includes(value.heartbeatDays) || !Number.isFinite(Date.parse(value.checkInAt))) throw new Error('This backup has an invalid or unsupported vault descriptor.');
  if (value.accountSub !== undefined && typeof value.accountSub !== 'string') throw new Error('This backup has invalid account binding data.');
  if (value.guardians && (!isHex(value.guardians.iv, 24) || typeof value.guardians.ciphertext !== 'string' || !/^[0-9a-f]+$/i.test(value.guardians.ciphertext) || value.guardians.ciphertext.length < 32)) throw new Error('This backup has invalid guardian recovery data.');
  if (value.autoLockMinutes !== undefined && ![5, 10, 15, 30].includes(value.autoLockMinutes)) throw new Error('This backup has an invalid auto-lock setting.');
  for (const date of [value.backupAt, value.recoveryTestAt]) if (date !== undefined && !Number.isFinite(Date.parse(date))) throw new Error('This backup has an invalid safety-check date.');
  return value;
}
function showSetup() {
  const isExisting = Boolean(localStorage.getItem(SETTINGS_KEY));
  const ownerName = authUser?.name || 'Md Shabbir Mia';
  $('#modal-root').innerHTML = `<div class="unlock-screen"><form class="unlock-card" id="unlock-form"><a class="brand" href="#"><span class="brand-mark">k</span><span>kithkeep</span></a><div class="eyebrow">A little peace of mind</div><h1>${isExisting ? 'Welcome back.' : 'Keep what matters close.'}</h1><p>${isExisting ? 'Enter your vault passphrase to unlock your encrypted keepsakes.' : 'Create a private vault for the things your loved ones may need, when they need them.'}</p>${isExisting ? `<div class="account-hint">${authUser ? `Signed in with Google as <strong>${escapeHtml(authUser.email)}</strong>.` : 'This is your local vault on this browser.'} A username identifies an account; the passphrase is what decrypts this vault.</div>` : ''}${!isExisting ? `<label class="field-label" for="owner-name">Your name (optional)</label><input class="input" id="owner-name" maxlength="70" value="${escapeHtml(ownerName)}" placeholder="How should we address you?">` : ''}<label class="field-label" for="passphrase">${isExisting ? 'Vault passphrase' : 'Create a strong passphrase'}</label><input class="input" id="passphrase" type="password" minlength="12" autocomplete="${isExisting ? 'current-password' : 'new-password'}" required placeholder="At least 12 characters"><div id="confirm-wrap" ${isExisting ? 'hidden' : ''}><label class="field-label" for="confirm-passphrase">Confirm passphrase</label><input class="input" id="confirm-passphrase" type="password" minlength="12" autocomplete="new-password" ${isExisting ? '' : 'required'} placeholder="Enter it once more"></div><p id="unlock-error" class="field-help" role="alert"></p><button class="btn btn-primary" style="width:100%;margin-top:12px" type="submit">${isExisting ? 'Unlock my vault' : 'Create my private vault'} <span>→</span></button><button type="button" class="btn btn-secondary" style="width:100%;margin-top:8px" data-action="restore-from-lock">Restore an encrypted backup</button>${isExisting ? '<button type="button" class="btn btn-secondary" style="width:100%;margin-top:8px" data-action="go-recovery">Recover with guardian shares</button>' : ''}<div class="unlock-foot">Your passphrase never leaves this browser. A username is not a secret. If you forget your passphrase, recovery requires your guardian shares and encrypted backup. This local prototype stores encrypted files in this browser only.</div></form></div>`;
}
function showSignIn() {
  $('#modal-root').innerHTML = `<div class="unlock-screen"><section class="unlock-card sign-in-card"><a class="brand" href="#"><span class="brand-mark">k</span><span>kithkeep</span></a><div class="eyebrow">A calmer way to plan ahead</div><h1>Welcome to your private space.</h1><p>Use your Google account to sign in. Your Google password stays with Google; Kithkeep never asks you to enter or store it.</p>${googleEnabled ? '<a class="btn btn-primary google-button" href="/auth/google"><span class="google-g">G</span>Continue with Google</a><a class="account-recovery" href="https://accounts.google.com/signin/recovery" rel="noreferrer">Recover your Google account</a>' : '<div class="notice notice-blue"><strong>Google Sign-In is ready to configure.</strong> Add your Google OAuth client ID, client secret, and app URL to the local environment. The setup steps are in the README.</div><button class="btn btn-secondary local-demo-button" data-action="continue-local">Continue with the local demo</button>'}<div class="unlock-foot">Google account recovery restores access to your Google account. It does not recover a forgotten vault passphrase or replace guardian shares. Your encrypted vault remains stored on this device.</div></section></div>`;
}
function updateProfile(user = null) {
  const row = $('.profile-row');
  if (!row) return;
  if (user) row.innerHTML = `<span class="avatar">${escapeHtml((user.name || user.email || 'G').slice(0, 1).toUpperCase())}</span><span><strong>${escapeHtml(user.name || 'Google account')}</strong><small>${escapeHtml(user.email)}</small></span><span class="more">Google</span>`;
  else row.innerHTML = '<span class="avatar">M</span><span><strong>Md Shabbir Mia</strong><small>shabbirmia520@gmail.com</small></span><span class="more">···</span>';
  const signout = $('#google-signout'); if (signout) signout.hidden = !user;
}
async function initializeAuth() {
  try {
    const [statusResponse, sessionResponse] = await Promise.all([fetch('/api/auth/status', { cache: 'no-store' }), fetch('/api/auth/me', { cache: 'no-store' })]);
    if (statusResponse.ok) googleEnabled = (await statusResponse.json()).googleEnabled === true;
    if (sessionResponse.ok) authUser = (await sessionResponse.json()).user;
  } catch { /* The app can still be used as a local demo if its auth endpoints are unreachable. */ }
  updateProfile(authUser);
  if (googleEnabled && !authUser) showSignIn();
  else if (!authUser) showSignIn();
  else showSetup();
}
function header(title, eyebrow, subtitle, action = '') { return `<div class="page-heading"><div><div class="eyebrow">${eyebrow}</div><h1>${title}</h1><p>${subtitle}</p></div>${action}</div>`; }
function emptyState(icon, title, body, action, view = 'vault') { return `<div class="empty-state"><div class="empty-icon">${icon}</div><strong>${title}</strong><p>${body}</p>${action ? `<button class="btn btn-secondary" data-view="${view}">${action}</button>` : ''}</div>`; }
function overviewHtml() {
  const checkin = checkinState(); const usage = getUsage(); const next = new Date(checkin.deadline);
  const activity = memoryItems.slice(0, 3).map((item) => `<div class="activity-row"><div class="activity-icon">▤</div><div><strong>${escapeHtml(item.name)}</strong><small>Added to your private vault</small></div><span class="activity-time">${formatDate(item.createdAt)}</span></div>`).join('');
  const guardianWord = guardians.length === 1 ? 'guardian' : 'guardians';
  return `${header('A thoughtful plan starts here.', 'YOUR PRIVATE LEGACY SPACE', 'A calm, secure place for the details your people may need.', '<div class="heading-actions"><button class="btn btn-secondary" data-view="safety">Safety checkup</button><button class="btn btn-primary" data-action="add-file">＋ Add to vault</button></div>')}
  <section class="hero-card"><div class="hero-copy"><div class="eyebrow">A NOTE TO YOUR FUTURE SELF</div><h2>Your people are worth<br>planning for.</h2><p>Keep the important things together, and make a simple plan for who can reach them when the time is right.</p><button class="btn btn-primary" data-view="guardians">Set up your guardians <span>→</span></button></div><div class="hero-symbol">✳</div></section>
  <div class="stats-grid"><article class="stat-card"><div class="stat-top"><span>Items kept safe</span><span>↗</span></div><div class="stat-value">${memoryItems.length} <span style="font-size:13px;font-weight:500;color:#8b958d">${memoryItems.length === 1 ? 'item' : 'items'}</span></div><div class="stat-foot">Encrypted before saving on this device</div></article><article class="stat-card"><div class="stat-top"><span>People in your circle</span><span>♧</span></div><div class="stat-value">${guardians.length} <span style="font-size:13px;font-weight:500;color:#8b958d">${guardianWord}</span></div><div class="stat-foot">${guardians.length >= 2 ? 'Recovery shares are ready to download' : 'Add trusted people to begin recovery setup'}</div></article><article class="stat-card"><div class="stat-top"><span>Your next check-in</span><span>◷</span></div><div class="stat-value">${checkin.days}<span style="font-size:13px;font-weight:500;color:#8b958d"> days</span></div><div class="stat-foot">${formatDate(next)} · ${descriptor.heartbeatDays}-day reminder interval</div></article></div>
  <div class="lower-grid"><section class="panel"><div class="panel-head"><h3>Recently added</h3><button data-view="vault">View your vault →</button></div>${activity || emptyState('▤', 'Your vault is ready for its first item', 'Add a document or file that would help the people you love.', 'Add your first item', 'vault')}</section><section class="checkin-card"><div class="checkin-title">A regular hello keeps your plan current.</div><p>Check in when it suits you. This local version shows your reminder date; it does not send alerts or release anything automatically.</p><div class="checkin-progress"><span style="width:${checkin.percent}%"></span></div><div class="checkin-meta"><span>Last check-in: ${formatDate(descriptor.checkInAt)}</span><span>${checkin.days} days left</span></div><div class="checkin-buttons"><button class="btn btn-secondary" data-action="checkin">✓ &nbsp;I’m here — reset my reminder</button><button class="btn btn-quiet" data-action="configure-interval">Adjust reminder</button></div></section></div>`;
}
function vaultHtml() {
  const sortItems = [...memoryItems].sort((a, b) => currentSort === 'oldest' ? new Date(a.createdAt) - new Date(b.createdAt) : new Date(b.createdAt) - new Date(a.createdAt));
  const filtered = sortItems.filter((item) => `${item.name} ${item.category || ''}`.toLowerCase().includes(searchTerm.toLowerCase()));
  const cards = filtered.map((item) => `<article class="file-card"><div class="file-icon">${item.kind === 'note' ? '✎' : item.mime?.startsWith('image/') ? '▧' : '▤'}</div><span class="category-pill">${escapeHtml(item.category || 'File')}</span><div class="file-title" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</div><div class="file-meta">${formatBytes(item.size)} · ${formatDate(item.createdAt)}</div><div class="file-actions"><button class="btn btn-secondary" data-action="download" data-id="${item.id}">${item.kind === 'note' ? 'Open note' : 'Download'}</button><button class="btn btn-quiet" data-action="delete" data-id="${item.id}" aria-label="Delete ${escapeHtml(item.name)}">Remove</button></div></article>`).join('');
  const empty = searchTerm ? `<div class="empty-state"><div class="empty-icon">⌕</div><strong>No matching keepsakes</strong><p>Try another search or clear your filter.</p><button class="btn btn-secondary" data-action="clear-search">Clear search</button></div>` : emptyState('▤', 'A place for what matters', 'Start with a document, a letter, or a file that would help the people you love.', 'Choose your first file');
  return `${header('Your private vault', 'THE IMPORTANT THINGS', 'Files and notes are encrypted before being saved on this device.', '<div class="heading-actions"><button class="btn btn-secondary" data-action="add-note">＋ Write a note</button><button class="btn btn-primary" data-action="add-file">＋ Add files</button></div>')}
  <div class="notice"><strong>Local prototype:</strong> Your encrypted keepsakes live in this browser profile. Use “Export backup” regularly and keep it somewhere safe. Nothing syncs to another device yet.</div><div class="vault-toolbar"><form id="search-form" class="search-form"><span>⌕</span><input class="input" id="file-search" type="search" value="${escapeHtml(searchTerm)}" placeholder="Search your keepsakes"><button class="btn btn-secondary" type="submit">Search</button></form><button id="sort-button" class="btn btn-quiet">${currentSort === 'newest' ? 'Newest first' : 'Oldest first'} ↕</button></div><div class="panel-head"><h3>${filtered.length} of ${memoryItems.length} ${memoryItems.length === 1 ? 'keepsake' : 'keepsakes'} <span style="font-weight:400;color:#9aa39c">· ${formatBytes(getUsage())} of 100 MB</span></h3></div><div class="vault-grid">${cards || empty}</div><p class="field-help" style="margin-top:15px">Each file is limited to 25 MB. Notes and file details are encrypted too. These limits apply to this browser prototype.</p><input id="file-input" type="file" multiple hidden>`;
}
function guardiansHtml() {
  const cards = guardians.map((guardian, index) => `<article class="guardian-card"><div class="guardian-top"><div class="guardian-avatar">${escapeHtml(guardian.name.slice(0, 1).toUpperCase())}</div><div><div class="guardian-name">${escapeHtml(guardian.name)}</div><div class="guardian-label">Guardian ${index + 1}${guardian.email ? ` · ${escapeHtml(guardian.email)}` : ''}</div></div></div><span class="status-pill">Recovery share created</span><p>This person needs their own share file. Share it with them privately and keep a separate backup.</p><button class="btn btn-secondary" data-action="download-share" data-id="${index}">↓ &nbsp;Download share again</button></article>`).join('');
  const setup = guardians.length ? '' : emptyState('♧', 'Choose the people you trust', 'Create three individual recovery shares. Any two can unlock the vault together.', 'Create guardian shares', 'guardians');
  return `${header('Your circle of trust', 'GUARDIAN RECOVERY', 'Choose people who can work together to access the vault if you can’t.', guardians.length < 2 ? '<button class="btn btn-primary" data-action="setup-guardians">＋ Set up guardians</button>' : '<button class="btn btn-secondary" data-action="setup-guardians">↻ &nbsp;Regenerate shares</button>')}
  <div class="notice notice-blue"><strong>How recovery works:</strong> Kithkeep creates three unique shares. Any two can reconstruct your vault key on your device. Keep the shares separate. Kithkeep does not send shares or contact guardians for you.</div>${guardians.length ? `<div class="guardian-grid">${cards}</div><div class="section-title">A simple safety checklist</div><div class="panel"><div class="activity-row"><div class="activity-icon">1</div><div><strong>Download each share</strong><small>Each guardian gets one different file.</small></div></div><div class="activity-row"><div class="activity-icon">2</div><div><strong>Deliver shares privately</strong><small>Use a trusted, separate channel. Don’t send all shares together.</small></div></div><div class="activity-row"><div class="activity-icon">3</div><div><strong>Practice recovery</strong><small>Try the recovery screen with two shares before you rely on your plan.</small></div></div></div>` : setup}`;
}
function recoveryHtml() {
  return `${header('A careful way back in.', 'GUARDIAN RECOVERY', 'Bring together two distinct guardian shares to unlock an encrypted backup.', '')}<div class="notice"><strong>Before you begin:</strong> To recover on a different device, first restore your encrypted backup file using the left menu. Shares and backups should be stored separately.</div><section class="panel recovery-card"><h2>Reconstruct vault access</h2><p>Enter two guardian share files or paste their contents. The shares are combined only in this browser and are never uploaded.</p><label class="field-label" for="share-one">Guardian share one</label><textarea class="textarea" id="share-one" placeholder="Paste the contents of the first .txt share file"></textarea><label class="field-label" for="share-two">Guardian share two</label><textarea class="textarea" id="share-two" placeholder="Paste the contents of the second .txt share file"></textarea><label class="field-label">Or select share files</label><input class="input" id="share-files" type="file" accept=".txt,text/plain" multiple><div class="field-help">Select exactly two different share files. File contents remain on your device.</div><div id="recovery-result" class="field-help" role="status" style="margin-top:14px"></div><div class="guardian-actions"><button class="btn btn-primary" data-action="recover">Reconstruct and unlock</button><button class="btn btn-secondary" data-action="test-recovery">Test these shares</button></div></section><div class="section-title">If you have forgotten your passphrase</div><div class="notice notice-blue">On this device, use the passphrase to unlock your vault. On another device, restore your encrypted backup first, then use two guardian shares here. This prototype does not offer account recovery or email support.</div>`;
}
function render() {
  const title = { overview: 'Overview', vault: 'My vault', guardians: 'Guardians', recovery: 'Recovery', safety: 'Safety checkup' }[currentView] || 'Overview';
  $('#crumb-current').textContent = title;
  document.querySelectorAll('.nav-item[data-view]').forEach((button) => button.classList.toggle('active', button.dataset.view === currentView));
  $('#content').innerHTML = currentView === 'vault' ? vaultHtml() : currentView === 'guardians' ? guardiansHtml() : currentView === 'recovery' ? recoveryHtml() : currentView === 'safety' ? renderSafetyPage(descriptor, guardians.length) : overviewHtml();
}
function go(view) { currentView = view; render(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
function showModal(title, description, inner, submitLabel, submitAction) {
  $('#modal-root').innerHTML = `<div class="modal-backdrop" data-action="close-modal"><form class="modal" id="active-modal"><div class="modal-head"><h2>${title}</h2><button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button></div><p>${description}</p>${inner}<div class="modal-actions"><button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button><button type="submit" class="btn btn-primary" data-submit-action="${submitAction}">${submitLabel}</button></div></form></div>`;
  $('#active-modal').addEventListener('submit', async (event) => { event.preventDefault(); await actions[submitAction](); });
}
function closeModal() { $('#modal-root').innerHTML = ''; }
function downloadText(filename, content, mime = 'text/plain') { const url = URL.createObjectURL(new Blob([content], { type: `${mime};charset=utf-8` })); const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 2000); }
function lock() { vaultKey = null; recoveredRawKey = null; memoryItems = []; guardians = []; $('#modal-root').innerHTML = ''; showSetup(); }
async function setupGuardianModal() {
  showModal('Create guardian shares', 'Confirm your vault passphrase, then add three trusted people. Their details are encrypted and each receives a distinct share file from you.', `<div class="notice notice-blue">Any two of the three shares can reconstruct your key. Share files are sensitive: deliver each one privately.</div><label class="field-label">Confirm your vault passphrase</label><input class="input" id="guardian-passphrase" type="password" required autocomplete="current-password" placeholder="Enter your vault passphrase"><div class="guardian-manage">${[1, 2, 3].map((n) => `<div class="card"><label class="field-label">Guardian ${n} name</label><input class="input guardian-name-input" maxlength="70" required placeholder="Trusted person ${n}"><label class="field-label">Email (optional)</label><input class="input guardian-email-input" type="email" maxlength="160" placeholder="name@example.com"></div>`).join('')}</div><p class="field-help">Regenerating shares invalidates any previous share files. Make sure you can distribute the new ones.</p>`, 'Create 3 recovery shares', 'create-guardians');
}
function addNoteModal() {
  showModal('Write a private note', 'Notes are encrypted on this device just like files. Keep each note under 20,000 characters for this prototype.', '<label class="field-label" for="note-title">Note title</label><input class="input" id="note-title" maxlength="100" required placeholder="A note for your family"><label class="field-label" for="note-content">Your note</label><textarea class="textarea note-content" id="note-content" maxlength="20000" required placeholder="Write what you want your trusted people to know…"></textarea><p class="field-help">Your note title and text are encrypted before they are saved.</p>', 'Encrypt and save note', 'save-note');
}
async function selectFiles() { const input = $('#file-input'); if (!input) { go('vault'); setTimeout(() => $('#file-input')?.click(), 0); return; } input.onchange = async () => { const files = [...input.files]; if (files.length) await addFiles(files); input.value = ''; }; input.click(); }
async function addFiles(files) {
  try {
    let total = getUsage();
    for (const file of files) {
      if (file.size > MAX_FILE) { toast(`${file.name} is larger than the 25 MB per-file limit.`, 'error'); continue; }
      if (total + file.size > MAX_TOTAL) { toast('This browser vault has reached its 100 MB storage limit.', 'error'); break; }
      const encrypted = await encryptBytes(await file.arrayBuffer(), vaultKey);
      const category = file.type.startsWith('image/') ? 'Image' : file.type.startsWith('application/pdf') ? 'PDF' : 'File';
      const metadata = await encryptText(JSON.stringify({ name: file.name, size: file.size, mime: file.type || 'application/octet-stream', kind: 'file', category, createdAt: new Date().toISOString() }), vaultKey);
      await dbPut({ id: crypto.randomUUID(), iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
      markBackupStale();
      total += file.size;
    }
    await refreshItems(); render(); toast('Your files were encrypted and saved in this browser.');
  } catch (error) { toast(error.message || 'Could not save these files.', 'error'); }
}
async function downloadItem(id) {
  const item = memoryItems.find((entry) => entry.id === id); if (!item) return;
  const bytes = await decryptBytes(item.ciphertext, item.iv, vaultKey);
  const content = item.kind === 'note' ? JSON.parse(new TextDecoder().decode(bytes)).content : bytes;
  const filename = item.kind === 'note' && !item.name.toLowerCase().endsWith('.txt') ? `${item.name}.txt` : item.name;
  const blob = new Blob([content], { type: item.mime }); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 2000);
}
async function saveNote() {
  try {
    const name = $('#note-title').value.trim(), content = $('#note-content').value;
    if (!name || !content.trim()) { toast('Add a title and note text first.', 'error'); return; }
    const plaintext = JSON.stringify({ content }); const bytes = new TextEncoder().encode(plaintext); const size = new TextEncoder().encode(content).byteLength;
    if (size > 250_000) { toast('This note is larger than the supported limit.', 'error'); return; }
    if (getUsage() + size > MAX_TOTAL) { toast('This browser vault has reached its 100 MB storage limit.', 'error'); return; }
    const encrypted = await encryptBytes(bytes, vaultKey);
    const metadata = await encryptText(JSON.stringify({ name, size, mime: 'text/plain', kind: 'note', category: 'Personal note', createdAt: new Date().toISOString() }), vaultKey);
    await dbPut({ id: crypto.randomUUID(), iv: encrypted.iv, ciphertext: encrypted.ciphertext, metadata });
    markBackupStale();
    await refreshItems(); closeModal(); render(); toast('Your note was encrypted and saved in this browser.');
  } catch (error) { toast(error.message || 'Could not save your note.', 'error'); }
}
async function downloadGuardianShare(index) {
  const guardian = guardians[index]; if (!guardian?.share) return;
  downloadText(`kithkeep-guardian-${index + 1}.txt`, `KITHKEEP GUARDIAN RECOVERY SHARE\n\nGuardian: ${guardian.name}\nShare: ${guardian.share}\n\nKeep this file private and separate from the other guardian shares. Two distinct shares are required for recovery.\n`);
}
async function createGuardians() {
  const names = [...document.querySelectorAll('.guardian-name-input')].map((el) => el.value.trim());
  const emails = [...document.querySelectorAll('.guardian-email-input')].map((el) => el.value.trim());
  if (names.some((name) => !name)) { toast('Add a name for all three guardians.', 'error'); return; }
  try {
    const shares = await splitVaultKeyForGuardians($('#guardian-passphrase').value, descriptor, 3, 2);
    const next = names.map((name, index) => ({ name, email: emails[index], share: shares[index] }));
    const sealed = await encryptText(JSON.stringify(next), vaultKey);
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY)); stored.guardians = sealed; localStorage.setItem(SETTINGS_KEY, JSON.stringify(stored));
    descriptor = stored; delete descriptor.recoveryTestAt; markBackupStale(); guardians = next; closeModal(); render();
    toast('Shares are ready. Download each one below, then give each person only their own file.');
  } catch (error) { toast(error.message || 'Could not create recovery shares.', 'error'); }
}
async function checkin() { descriptor.checkInAt = new Date().toISOString(); descriptor.checkInCount = (descriptor.checkInCount || 0) + 1; localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor)); render(); toast('Your check-in reminder has been reset.'); }
function configureIntervalModal() {
  const choices = [7, 14, 30, 60, 90, 180];
  const options = choices.map((days) => `<option value="${days}" ${descriptor.heartbeatDays === days ? 'selected' : ''}>Every ${days} days</option>`).join('');
  showModal('Choose your reminder interval', 'This only changes the reminder displayed in your local vault. It does not send messages or release data.', `<label class="field-label" for="heartbeat-days">Check-in reminder</label><select id="heartbeat-days" class="input">${options}</select><p class="field-help">Your next reminder is calculated from your last check-in. You can change this any time.</p>`, 'Save reminder', 'save-interval');
}
async function exportBackup() {
  try {
    descriptor.backupAt = new Date().toISOString(); storeDescriptor();
    const all = await dbAll(); const backup = { product: 'Kithkeep local vault', version: 1, exportedAt: new Date().toISOString(), descriptor, encryptedItems: all.map((item) => ({ ...item, ciphertext: bytesToBase64(item.ciphertext) })) };
    downloadText(`kithkeep-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(backup), 'application/json'); render(); toast('Encrypted backup exported. Store it somewhere safe.');
  } catch (error) { toast(error.message || 'Backup export failed.', 'error'); }
}
async function restoreBackup(file) {
  try {
    if (file.size > 150 * 1024 * 1024) throw new Error('Backup is larger than 150 MB.');
    const backup = JSON.parse(await file.text());
    if (backup.product !== 'Kithkeep local vault' || backup.version !== 1 || !backup.descriptor || !Array.isArray(backup.encryptedItems) || backup.encryptedItems.length > 500) throw new Error('This is not a supported Kithkeep backup.');
    validateDescriptor(backup.descriptor);
    const ids = new Set();
    const items = backup.encryptedItems.map((item) => {
      if (typeof item.id !== 'string' || ids.has(item.id) || typeof item.iv !== 'string' || !item.metadata || typeof item.ciphertext !== 'string') throw new Error('This backup contains an invalid item.');
      ids.add(item.id);
      const ciphertext = base64ToBytes(item.ciphertext);
      if (ciphertext.byteLength > MAX_FILE + 16) throw new Error('This backup contains a file larger than the supported limit.');
      return { id: item.id, iv: item.iv, metadata: item.metadata, ciphertext: ciphertext.buffer };
    });
    await dbReplace(items); descriptor = backup.descriptor; localStorage.setItem(SETTINGS_KEY, JSON.stringify(backup.descriptor));
    lock(); toast('Backup restored. Unlock it with the original passphrase or recover with two guardian shares.');
  } catch (error) { toast(error.message || 'Could not restore this backup.', 'error'); }
}
async function readShares() {
  const typed = [$('#share-one')?.value.trim(), $('#share-two')?.value.trim()].filter(Boolean);
  const files = [...($('#share-files')?.files || [])];
  const fromFiles = await Promise.all(files.map((file) => file.text()));
  const all = [...typed, ...fromFiles].filter(Boolean);
  if (all.length !== 2) throw new Error('Enter or select exactly two guardian shares.');
  return all;
}
async function verifyRecoveredKey(key) {
  let verified = 0;
  for (const item of await dbAll()) { await decryptText(item.metadata, key); verified++; }
  if (descriptor?.guardians) { await decryptText(descriptor.guardians, key); verified++; }
  if (!verified) throw new Error('There is no encrypted vault data to verify these shares against yet. Set up guardians and save a note or file first.');
}
async function recover(testOnly) {
  const result = $('#recovery-result');
  try {
    const shares = await readShares(); const raw = combineShares(shares);
    const key = await importRawKey(raw);
    await verifyRecoveredKey(key);
    if (testOnly) { descriptor.recoveryTestAt = new Date().toISOString(); storeDescriptor(); if (result) { result.textContent = 'These shares reconstructed the key for this vault. The test changed no files.'; result.style.color = '#54856a'; } return; }
    vaultKey = key; recoveredRawKey = raw; guardians = descriptor?.guardians ? JSON.parse(await decryptText(descriptor.guardians, key)) : []; await refreshItems(); closeModal(); go('overview'); toast('Vault recovered. Set a new passphrase to keep access on this device.');
    showModal('Set a new vault passphrase', 'You recovered access with your guardian shares. Create a new passphrase so this vault can be unlocked normally again.', '<label class="field-label">New passphrase</label><input class="input" id="recovery-new-pass" type="password" minlength="12" required placeholder="At least 12 characters"><label class="field-label">Confirm new passphrase</label><input class="input" id="recovery-confirm-pass" type="password" minlength="12" required placeholder="Enter it once more"><p id="recovery-reset-error" class="field-help" role="alert"></p>', 'Save new passphrase', 'save-recovery-passphrase');
  } catch (error) { if (result) { result.textContent = error.message || 'Could not recover this vault.'; result.style.color = '#a44c3c'; } else toast(error.message || 'Recovery failed.', 'error'); }
}
const actions = {
  'add-file': selectFiles,
  'add-note': addNoteModal,
  'save-note': saveNote,
  'setup-guardians': setupGuardianModal,
  'create-guardians': createGuardians,
  checkin,
  'download-share': async (el) => downloadGuardianShare(Number(el.dataset.id)),
  download: async (el) => downloadItem(el.dataset.id),
  delete: async (el) => { const item = memoryItems.find((entry) => entry.id === el.dataset.id); if (item && confirm(`Remove “${item.name}” from this browser vault?`)) { await dbDelete(item.id); markBackupStale(); await refreshItems(); render(); toast('Item removed from this browser.'); } },
  recover: () => recover(false),
  'test-recovery': () => recover(true),
  'continue-local': () => { $('#modal-root').innerHTML = ''; showSetup(); },
  'clear-search': () => { searchTerm = ''; render(); },
  'configure-interval': configureIntervalModal,
  'save-interval': async () => {
    const days = Number($('#heartbeat-days').value);
    if (![7, 14, 30, 60, 90, 180].includes(days)) { toast('Choose one of the listed reminder intervals.', 'error'); return; }
    descriptor.heartbeatDays = days; localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor)); closeModal(); render(); toast('Your reminder interval was updated.');
  },
  'save-auto-lock': async () => {
    const minutes = Number($('#auto-lock-setting').value);
    if (![5, 10, 15, 30].includes(minutes)) { toast('Choose a listed auto-lock period.', 'error'); return; }
    descriptor.autoLockMinutes = minutes; storeDescriptor(); render(); toast('Automatic screen lock updated.');
  },
  'go-recovery': () => { $('#modal-root').innerHTML = ''; go('recovery'); },
  'restore-from-lock': () => $('#restore-input').click(),
  'save-recovery-passphrase': async () => {
    const password = $('#recovery-new-pass').value, error = $('#recovery-reset-error');
    if (password.length < 12) { error.textContent = 'Choose a passphrase with at least 12 characters.'; return; }
    if (password !== $('#recovery-confirm-pass').value) { error.textContent = 'Those passphrases do not match.'; return; }
    try { const wrapping = await wrapRawVaultKey(password, recoveredRawKey); Object.assign(descriptor, wrapping); markBackupStale(); storeDescriptor(); recoveredRawKey = null; closeModal(); toast('New passphrase saved.'); }
    catch (exception) { error.textContent = exception.message || 'Could not update your passphrase.'; }
  },
  'close-modal': closeModal,
  'export-backup': exportBackup,
  'checkin': checkin,
};

document.addEventListener('click', async (event) => {
  const viewButton = event.target.closest('[data-view]'); if (viewButton) { go(viewButton.dataset.view); return; }
  const actionButton = event.target.closest('[data-action]');
  if (actionButton) {
    const name = actionButton.dataset.action;
    if (actions[name]) { try { await actions[name](actionButton); } catch (error) { toast(error.message || 'Something went wrong.', 'error'); } }
    return;
  }
  if (event.target.id === 'backup-button') await exportBackup();
  if (event.target.id === 'restore-button') $('#restore-input').click();
  if (event.target.id === 'lock-button') lock();
  if (event.target.id === 'google-signout' && authUser) {
    try { const response = await fetch('/auth/logout', { method: 'POST' }); if (!response.ok) throw new Error('Could not end the Google session.'); authUser = null; lock(); updateProfile(); showSignIn(); }
    catch (error) { toast(error.message || 'Could not sign out.', 'error'); }
  }
  if (event.target.id === 'help-button') showModal('A private place for your people', 'Kithkeep helps you prepare important files and a thoughtful recovery plan. In this prototype, encryption and recovery happen in your browser.', '<div class="notice">This version has no accounts, cloud storage, automatic alerts, legal verification, or subscription billing. Your files stay on this browser unless you export an encrypted backup.</div><div class="field-help">AES-GCM encryption and PBKDF2 key wrapping use the built-in Web Crypto API. Keep your passphrase, backup, and guardian shares safe.</div>', 'Got it', 'close-modal');
  if (event.target.id === 'sort-button') { currentSort = currentSort === 'newest' ? 'oldest' : 'newest'; render(); }
});
document.addEventListener('change', async (event) => {
  if (event.target.id === 'restore-input' && event.target.files?.[0]) { await restoreBackup(event.target.files[0]); event.target.value = ''; }
  if (event.target.id === 'share-files' && event.target.files?.length) { try { const shares = await Promise.all([...event.target.files].map((file) => file.text())); if (shares.length >= 1) $('#share-one').value = shares[0]; if (shares.length >= 2) $('#share-two').value = shares[1]; toast('Share files loaded locally.'); } catch { toast('Could not read share files.', 'error'); } }
});
document.addEventListener('submit', async (event) => {
  if (event.target.id === 'search-form') { event.preventDefault(); searchTerm = $('#file-search').value.trim(); render(); return; }
  if (event.target.id !== 'unlock-form') return; event.preventDefault();
  const password = $('#passphrase').value; const isExisting = Boolean(localStorage.getItem(SETTINGS_KEY)); const error = $('#unlock-error'); error.textContent = '';
  try {
    if (!isExisting) {
      if (password.length < 12) throw new Error('Choose a passphrase with at least 12 characters.');
      if (password !== $('#confirm-passphrase').value) throw new Error('Those passphrases do not match.');
      const setup = await createVaultKeys(password); descriptor = setup.descriptor;
      if (authUser?.sub) descriptor.accountSub = authUser.sub;
      const ownerName = $('#owner-name').value.trim();
      if (ownerName) descriptor.owner = (await encryptText(ownerName, setup.key));
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor)); vaultKey = setup.key; guardians = []; await refreshItems(); $('#modal-root').innerHTML = ''; render(); toast('Your private vault is ready.');
    } else {
      descriptor = validateDescriptor(JSON.parse(localStorage.getItem(SETTINGS_KEY)));
      if (descriptor.accountSub && (!authUser?.sub || descriptor.accountSub !== authUser.sub)) throw new Error('This vault is linked to a different Google account. Sign in with the account that created it.');
      vaultKey = await unlockVault(password, descriptor);
      if (authUser?.sub && !descriptor.accountSub) { descriptor.accountSub = authUser.sub; localStorage.setItem(SETTINGS_KEY, JSON.stringify(descriptor)); }
      guardians = descriptor.guardians ? JSON.parse(await decryptText(descriptor.guardians, vaultKey)) : [];
      await refreshItems(); $('#modal-root').innerHTML = ''; render(); toast('Your vault is unlocked.');
    }
  } catch (exception) { error.textContent = exception.name === 'OperationError' ? 'That passphrase could not unlock this vault. Try again or use your guardian shares.' : exception.message || 'Could not open the vault.'; }
});

if (!globalThis.crypto?.subtle || !('indexedDB' in globalThis)) {
  $('#modal-root').innerHTML = '<div class="unlock-screen"><div class="unlock-card"><h1>Open Kithkeep securely</h1><p>This browser needs Web Crypto and IndexedDB. Please open the app on localhost or HTTPS using a current browser.</p></div></div>';
  } else {
  initializeAuth();
  installIdleLock({ isUnlocked: () => Boolean(vaultKey), lock, getTimeoutMs: () => (descriptor?.autoLockMinutes || 15) * 60_000 });
}
