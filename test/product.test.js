import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSafetyChecklist, renderSafetyPage } from '../safety.js';
import { isIdleExpired, installIdleLock } from '../session-lock.js';
import { LEGACY_TEMPLATES, summarizeWishes, appendAuditEntry, renderLegacyPlanPage, renderFieldGuideHtml, renderShamirDiagramSvg } from '../legacy.js';
import { evaluatePassphraseStrength, summarizeStorageByCategory, inspectBackupSummary, SAMPLE_LEGACY_PACK, buildOnboardingSteps, generateCheckinIcs, formatGuardianInviteMessage } from '../vault-insights.js';

const baseVault = {
  heartbeatDays: 30,
  checkInAt: '2026-12-01T00:00:00.000Z',
  backupAt: '2026-12-05T00:00:00.000Z',
  recoveryTestAt: '2026-12-04T00:00:00.000Z',
  guardians: { iv: '0'.repeat(24), ciphertext: '1'.repeat(64) },
};

test('safety checklist reports the four configured safeguards as ready', () => {
  const result = buildSafetyChecklist(baseVault, 3, Date.parse('2026-12-07T00:00:00.000Z'));
  assert.equal(result.readyCount, 4);
  assert.equal(result.percent, 100);
  assert.equal(result.checks.every((check) => check.ready), true);
});

test('safety checklist calls out stale backup, untested recovery, and overdue check-in', () => {
  const result = buildSafetyChecklist({ ...baseVault, backupAt: undefined, recoveryTestAt: undefined, checkInAt: '2026-10-01T00:00:00.000Z' }, 1, Date.parse('2026-12-07T00:00:00.000Z'));
  assert.deepEqual(result.checks.filter((check) => !check.ready).map((check) => check.id), ['guardians', 'backup', 'recovery', 'checkin']);
  assert.equal(result.percent, 0);
});

test('idle lock expires only after the configured timeout', () => {
  assert.equal(isIdleExpired(1000, 1999, 1000), false);
  assert.equal(isIdleExpired(1000, 2000, 1000), true);
  assert.equal(isIdleExpired(1000, 500, 1000), false);
});

test('idle lock resets on activity and locks after the final inactivity period', () => {
  const listeners = new Map();
  const doc = {
    visibilityState: 'visible',
    addEventListener: (name, fn) => listeners.set(name, fn),
    removeEventListener: (name) => listeners.delete(name),
  };
  let currentTime = 0, scheduled, locked = false, unlocked = true;
  const stop = installIdleLock({ documentRef: doc, now: () => currentTime, getTimeoutMs: () => 100, isUnlocked: () => unlocked, lock: () => { locked = true; unlocked = false; }, setTimer: (fn) => { scheduled = fn; return 1; }, clearTimer: () => {} });
  currentTime = 80; listeners.get('keydown')(); currentTime = 150; scheduled(); assert.equal(locked, false);
  currentTime = 180; scheduled(); assert.equal(locked, true);
  stop(); assert.equal(listeners.size, 0);
});

test('safety screen offers actions without making an automatic-release promise', () => {
  const html = renderSafetyPage(baseVault, 3);
  assert.match(html, /data-action="export-backup"/);
  assert.match(html, /data-action="checkin"/);
  assert.match(html, /id="auto-lock-setting"/);
  assert.match(html, /never releases access because of a missed check-in/);
  assert.match(html, /data-action="open-change-passphrase"/);
  assert.match(html, /data-action="verify-integrity"/);
});

test('legacy plan tracks wishes, audit log bounds, templates, and visual assets', () => {
  assert.equal(LEGACY_TEMPLATES.length, 5);
  const summary = summarizeWishes([{ id: 'will-location', done: true, note: 'Top desk drawer' }]);
  assert.equal(summary.completed, 1);
  assert.equal(summary.total, 6);
  let entries = [];
  for (let i = 0; i < 45; i++) entries = appendAuditEntry(entries, `Action ${i}`, 'Detail');
  assert.equal(entries.length, 40);
  const pageHtml = renderLegacyPlanPage({ wishes: summary.items, contacts: [{ name: 'Alex', role: 'Executor' }], ownerName: 'Maya', vaultId: 'KK-1234-ABCD' });
  assert.match(pageHtml, /Top desk drawer/);
  assert.match(pageHtml, /Alex/);
  assert.match(renderFieldGuideHtml(), /\/src\/assets\/images\//);
  assert.match(renderShamirDiagramSvg(), /<svg/);
});

test('vault insights evaluate passphrase strength, storage summary, and backup inspection', () => {
  assert.equal(evaluatePassphraseStrength('short').score, 1);
  assert.equal(evaluatePassphraseStrength('Four Random Correct Horses 2026!').score, 4);
  const storage = summarizeStorageByCategory([
    { category: 'PDF', size: 2048 },
    { category: 'PDF', size: 1024 },
    { category: 'Personal note', size: 512 },
  ]);
  assert.equal(storage.totalBytes, 3584);
  assert.equal(storage.categories[0].category, 'PDF');
  assert.equal(storage.categories[0].count, 2);
  const inspected = inspectBackupSummary({
    product: 'Kithkeep local vault',
    version: 1,
    exportedAt: '2026-12-06T00:00:00.000Z',
    descriptor: { salt: 'abcdef1234567890abcdef1234567890', heartbeatDays: 30, guardians: { iv: '0', ciphertext: '1' } },
    encryptedItems: [{ id: '1' }, { id: '2' }],
  });
  assert.equal(inspected.itemCount, 2);
  assert.equal(inspected.hasGuardians, true);
  assert.equal(inspected.saltPrefix, 'KK-ABCD-EF12');
  assert.equal(SAMPLE_LEGACY_PACK.notes.length, 2);

  const onboarding = buildOnboardingSteps({ itemCount: 1, wishCompleted: 0, contactCount: 1, guardianCount: 0, hasBackup: false });
  assert.equal(onboarding.doneCount, 2);
  assert.equal(onboarding.allDone, false);

  const ics = generateCheckinIcs({ checkInAt: '2026-12-01T00:00:00.000Z', heartbeatDays: 30 }, 'Maya');
  assert.match(ics, /BEGIN:VCALENDAR/);
  assert.match(ics, /DTSTART;VALUE=DATE:20261231/);
  assert.match(ics, /Reminder for Maya/);

  const invite = formatGuardianInviteMessage('Sam', 'Maya', 'KK-1111-2222');
  assert.match(invite, /Hi Sam/);
  assert.match(invite, /KK-1111-2222/);
});
