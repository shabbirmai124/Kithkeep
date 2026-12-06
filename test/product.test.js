import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSafetyChecklist, renderSafetyPage } from '../safety.js';
import { isIdleExpired, installIdleLock } from '../session-lock.js';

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
});
