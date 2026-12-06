export function isIdleExpired(lastActivityAt, now, timeoutMs) {
  return Number.isFinite(lastActivityAt) && Number.isFinite(now) && Number.isFinite(timeoutMs) && timeoutMs > 0 && now - lastActivityAt >= timeoutMs;
}

export function installIdleLock({ isUnlocked, lock, getTimeoutMs, documentRef = document, now = () => Date.now(), setTimer = setInterval, clearTimer = clearInterval }) {
  let lastActivityAt = now();
  let disposed = false, timer;
  const noteActivity = () => { if (!disposed && documentRef.visibilityState !== 'hidden') lastActivityAt = now(); };
  const dispose = () => {
    if (disposed) return;
    disposed = true;
    clearTimer(timer);
    for (const name of ['pointerdown', 'keydown', 'touchstart']) documentRef.removeEventListener(name, noteActivity);
    documentRef.removeEventListener('visibilitychange', onVisibilityChange);
  };
  const check = () => {
    if (!disposed && isUnlocked() && isIdleExpired(lastActivityAt, now(), getTimeoutMs())) {
      lastActivityAt = now();
      lock();
    }
  };
  const onVisibilityChange = () => { if (documentRef.visibilityState === 'visible') check(); };
  timer = setTimer(check, 5000);
  for (const name of ['pointerdown', 'keydown', 'touchstart']) documentRef.addEventListener(name, noteActivity, { passive: true });
  documentRef.addEventListener('visibilitychange', onVisibilityChange);
  return dispose;
}
