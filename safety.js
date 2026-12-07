import { ASSET_PATHS, renderEncryptionArchitectureSvg } from './legacy.js';

const daysBetween = (current, previous) => Math.floor((current - Date.parse(previous)) / 86_400_000);

export function buildSafetyChecklist(descriptor, guardianCount, now = Date.now()) {
  const daysSinceBackup = descriptor.backupAt ? daysBetween(now, descriptor.backupAt) : Infinity;
  const daysSinceRecoveryTest = descriptor.recoveryTestAt ? daysBetween(now, descriptor.recoveryTestAt) : Infinity;
  const deadline = Date.parse(descriptor.checkInAt) + descriptor.heartbeatDays * 86_400_000;
  const checkinCurrent = Number.isFinite(deadline) && now < deadline;
  const checks = [
    { id: 'guardians', title: 'Guardian shares', ready: guardianCount === 3 && Boolean(descriptor.guardians), detail: guardianCount === 3 ? 'Three shares are set up. Keep them with three trusted people.' : 'Set up three trusted people so two shares can recover your vault.', action: 'guardians', actionLabel: guardianCount === 3 ? 'Review guardians' : 'Set up guardians' },
    { id: 'backup', title: 'Encrypted backup', ready: daysSinceBackup >= 0 && daysSinceBackup <= 30, detail: daysSinceBackup <= 30 ? `Last exported ${daysSinceBackup} day${daysSinceBackup === 1 ? '' : 's'} ago.` : 'Export a fresh backup and store it somewhere separate from your device.', action: 'export-backup', actionLabel: 'Export backup' },
    { id: 'recovery', title: 'Recovery practice', ready: daysSinceRecoveryTest >= 0 && daysSinceRecoveryTest <= 90, detail: daysSinceRecoveryTest <= 90 ? `Recovery was checked ${daysSinceRecoveryTest} day${daysSinceRecoveryTest === 1 ? '' : 's'} ago.` : 'Practice with two guardian shares to confirm they match this vault.', action: 'recovery', actionLabel: 'Test recovery' },
    { id: 'checkin', title: 'Check-in reminder', ready: checkinCurrent, detail: checkinCurrent ? `Your next reminder is ${new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(new Date(deadline))}.` : 'Your reminder is due. Check in to reset its date.', action: 'checkin', actionLabel: checkinCurrent ? 'Check in now' : 'Reset reminder' },
  ];
  const readyCount = checks.filter((check) => check.ready).length;
  return { checks, readyCount, total: checks.length, percent: Math.round(readyCount / checks.length * 100) };
}

const safeText = (text = '') => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));

export function renderSafetyPage(descriptor, guardianCount, extra = {}) {
  const summary = buildSafetyChecklist(descriptor, guardianCount);
  const rows = summary.checks.map((check) => {
    const view = check.action === 'guardians' ? 'guardians' : check.action === 'recovery' ? 'recovery' : 'safety';
    const action = check.action === 'export-backup' || check.action === 'checkin';
    const target = action ? ' data-action="' + check.action + '"' : ' data-view="' + view + '"';
    return '<article class="safety-row ' + (check.ready ? 'is-ready' : 'needs-attention') + '"><span class="safety-check-icon">' + (check.ready ? '✓' : '!') + '</span><div class="safety-row-copy"><strong>' + safeText(check.title) + '</strong><small>' + safeText(check.detail) + '</small></div><button class="btn btn-secondary"' + target + '>' + safeText(check.actionLabel) + '</button></article>';
  }).join('');
  const lockMinutes = descriptor.autoLockMinutes || 15;
  const options = [5, 10, 15, 30].map((minutes) => '<option value="' + minutes + '"' + (minutes === lockMinutes ? ' selected' : '') + '>' + minutes + ' minutes</option>').join('');
  const integrityText = extra.integrityStatus ? safeText(extra.integrityStatus) : 'Run an instant local check to verify all encrypted records and metadata decrypt cleanly.';
  const usedLabel = extra.usedLabel ? safeText(extra.usedLabel) : 'Local encrypted storage';
  const breakdownHtml = Array.isArray(extra.categoryBreakdown) && extra.categoryBreakdown.length
    ? '<div class="breakdown-list">' + extra.categoryBreakdown.map((row) => '<div class="breakdown-row"><span>' + safeText(row.category) + '</span><span class="tabular-nums">' + row.count + ' ' + (row.count === 1 ? 'item' : 'items') + ' · ' + safeText(row.formattedBytes) + '</span></div>').join('') + '</div>'
    : '<p class="field-help">No files or notes stored in this vault yet.</p>';

  return '<div class="page-heading"><div><div class="eyebrow">Safety checkup &amp; security</div><h1>A safer plan, step by step.</h1><p>Check that your recovery shares, backup, and reminders are ready when your family needs them.</p></div><div class="heading-actions"><button type="button" class="btn btn-secondary" data-action="inspect-backup">Inspect backup file</button><button type="button" class="btn btn-secondary" data-action="open-guide">Field guide</button><button type="button" class="btn btn-primary" data-action="export-backup">Export backup</button></div></div>' +
    '<section class="editorial-split">' +
    '<div class="editorial-media"><img src="' + ASSET_PATHS.safety + '" alt="Brushed brass compass beside archival safety checklists" referrerpolicy="no-referrer" onerror="this.style.display=\'none\'"><div class="media-fallback">Safety Checkup</div></div>' +
    '<div class="editorial-body"><div class="safety-score-inline"><div class="safety-score-value tabular-nums">' + summary.percent + '<span>%</span></div><div><strong>' + summary.readyCount + ' of ' + summary.total + ' safeguards are current</strong><p>Keep your backup and guardian shares separate. Kithkeep never releases access because of a missed check-in.</p></div></div><div class="safety-meter"><span style="width:' + summary.percent + '%"></span></div><div class="meta-row-clean" style="margin-top:12px"><span>' + usedLabel + '</span><span aria-hidden="true">·</span><span>Auto-lock ' + lockMinutes + ' min</span><span aria-hidden="true">·</span><span>PBKDF2 600,000 rounds</span></div></div>' +
    '</section>' +
    '<section class="panel safety-checklist"><div class="panel-head"><h3>Your recovery checklist</h3><span class="field-help">Updated just now</span></div>' + rows + '</section>' +
    '<div class="security-grid">' +
    '<section class="panel auto-lock-panel"><div><div class="panel-head"><h3>Automatic screen lock</h3></div><p>Lock this vault after a period without activity. Your encrypted files remain saved on this device.</p></div><label class="auto-lock-control"><span class="field-label">Lock after</span><select id="auto-lock-setting" class="input">' + options + '</select><button class="btn btn-secondary" data-action="save-auto-lock">Save</button></label></section>' +
    '<section class="panel security-card"><div class="panel-head"><h3>Change vault passphrase</h3></div><p>Re-wrap your vault key with a new passphrase while keeping all encrypted files and existing guardian shares valid.</p><div class="security-actions"><button type="button" class="btn btn-secondary" data-action="open-change-passphrase">Change passphrase</button></div></section>' +
    '<section class="panel security-card"><div class="panel-head"><h3>Verify vault integrity</h3></div><p>' + integrityText + '</p><div class="security-actions"><button type="button" class="btn btn-secondary" data-action="verify-integrity">Verify all records</button></div></section>' +
    '<section class="panel security-card"><div class="panel-head"><h3>Storage by category</h3></div>' + breakdownHtml + '</section>' +
    '<section class="panel security-card"><div class="panel-head"><h3>Backup inspector</h3></div><p>Inspect any exported <code>.json</code> backup file to preview its Vault ID and contents without modifying your current vault.</p><div class="security-actions"><button type="button" class="btn btn-secondary" data-action="inspect-backup">Inspect a backup file</button></div></section>' +
    '<section class="panel security-card"><div class="panel-head"><h3>Reset browser vault</h3></div><p>Permanently remove encrypted items and vault settings from this browser after exporting a backup.</p><div class="security-actions"><button type="button" class="btn btn-danger" data-action="open-wipe-vault">Erase local vault</button></div></section>' +
    '</div>' +
    '<section class="panel" style="margin-top:16px"><div class="panel-head"><h3>End-to-end local encryption architecture</h3><span class="field-help">Web Crypto AES-256-GCM</span></div>' + renderEncryptionArchitectureSvg() + '</section>' +
    '<div class="notice notice-blue" style="margin-top:16px"><strong>Local reminder only:</strong> This prototype does not send alerts, verify a person’s death, or release files automatically. The safety score is a planning checklist, not a security certification.</div>';
}
