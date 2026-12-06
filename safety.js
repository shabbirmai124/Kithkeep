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

export function renderSafetyPage(descriptor, guardianCount) {
  const summary = buildSafetyChecklist(descriptor, guardianCount);
  const rows = summary.checks.map((check) => {
    const view = check.action === 'guardians' ? 'guardians' : check.action === 'recovery' ? 'recovery' : 'safety';
    const action = check.action === 'export-backup' || check.action === 'checkin';
    const target = action ? ' data-action="' + check.action + '"' : ' data-view="' + view + '"';
    return '<article class="safety-row ' + (check.ready ? 'is-ready' : 'needs-attention') + '"><span class="safety-check-icon">' + (check.ready ? '✓' : '!') + '</span><div class="safety-row-copy"><strong>' + safeText(check.title) + '</strong><small>' + safeText(check.detail) + '</small></div><button class="btn btn-secondary"' + target + '>' + safeText(check.actionLabel) + '</button></article>';
  }).join('');
  const lockMinutes = descriptor.autoLockMinutes || 15;
  const options = [5, 10, 15, 30].map((minutes) => '<option value="' + minutes + '"' + (minutes === lockMinutes ? ' selected' : '') + '>' + minutes + ' minutes</option>').join('');
  return '<div class="page-heading"><div><div class="eyebrow">SAFETY CHECKUP</div><h1>A safer plan, step by step.</h1><p>Check that your recovery shares, backup, and reminders are ready when your family needs them.</p></div></div>' +
    '<div class="safety-score-card"><div class="safety-score-value">' + summary.percent + '<span>%</span></div><div><strong>' + summary.readyCount + ' of ' + summary.total + ' safeguards are current</strong><p>Keep your backup and guardian shares separate. Kithkeep never releases access because of a missed check-in.</p></div><div class="safety-meter"><span style="width:' + summary.percent + '%"></span></div></div>' +
    '<section class="panel safety-checklist"><div class="panel-head"><h3>Your recovery checklist</h3><span class="field-help">Updated just now</span></div>' + rows + '</section>' +
    '<section class="panel auto-lock-panel"><div><div class="panel-head"><h3>Automatic screen lock</h3></div><p>Lock this vault after a period without activity. Your encrypted files remain saved on this device.</p></div><label class="auto-lock-control"><span class="field-label">Lock after</span><select id="auto-lock-setting" class="input">' + options + '</select><button class="btn btn-secondary" data-action="save-auto-lock">Save</button></label></section>' +
    '<div class="notice notice-blue"><strong>Local reminder only:</strong> This prototype does not send alerts, verify a person’s death, or release files automatically. The safety score is a planning checklist, not a security certification.</div>';
}
