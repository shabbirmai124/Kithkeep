export function evaluatePassphraseStrength(passphrase = '') {
  const value = String(passphrase);
  if (!value) return { score: 0, label: 'Enter a passphrase', hint: 'Use at least 12 characters—longer passphrases or multi-word phrases work best.' };
  let score = 0;
  if (value.length >= 12) score += 1;
  if (value.length >= 16) score += 1;
  if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score += 1;
  if (/\d/.test(value)) score += 1;
  if (/[^a-zA-Z0-9\s]/.test(value) || value.trim().split(/\s+/).length >= 4) score += 1;

  if (value.length < 12) {
    return { score: 1, label: 'Too short', hint: `Add ${12 - value.length} more character${12 - value.length === 1 ? '' : 's'} to meet the 12-character minimum.` };
  }
  if (score <= 2) return { score: 2, label: 'Fair', hint: 'Add uppercase letters, numbers, symbols, or another word to strengthen it.' };
  if (score <= 3) return { score: 3, label: 'Good', hint: 'Solid passphrase. Keep it unique to Kithkeep and store a recovery backup separately.' };
  return { score: 4, label: 'Strong', hint: 'Strong passphrase with high resistance against offline guessing.' };
}

export function summarizeStorageByCategory(items = []) {
  const buckets = new Map();
  let totalBytes = 0;
  for (const item of items) {
    const category = item.category || 'File';
    const current = buckets.get(category) || { category, count: 0, bytes: 0 };
    current.count += 1;
    current.bytes += Number(item.size) || 0;
    totalBytes += Number(item.size) || 0;
    buckets.set(category, current);
  }
  return {
    totalBytes,
    totalItems: items.length,
    categories: [...buckets.values()].sort((a, b) => b.bytes - a.bytes),
  };
}

export function inspectBackupSummary(rawJson) {
  const backup = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  if (!backup || backup.product !== 'Kithkeep local vault' || backup.version !== 1 || !backup.descriptor || !Array.isArray(backup.encryptedItems)) {
    throw new Error('This file is not a valid Kithkeep JSON backup.');
  }
  const d = backup.descriptor;
  return {
    exportedAt: backup.exportedAt || null,
    createdAt: d.createdAt || null,
    itemCount: backup.encryptedItems.length,
    hasGuardians: Boolean(d.guardians),
    hasLegacyPlan: Boolean(d.legacyPlan),
    hasContacts: Boolean(d.contacts),
    heartbeatDays: d.heartbeatDays || 30,
    saltPrefix: typeof d.salt === 'string' ? `KK-${d.salt.slice(0, 4).toUpperCase()}-${d.salt.slice(4, 8).toUpperCase()}` : 'Unknown',
  };
}

export const SAMPLE_LEGACY_PACK = {
  notes: [
    {
      title: 'Welcome letter for my family',
      category: 'Personal note',
      pinned: true,
      content: 'Dear family,\n\nThis sample note demonstrates how encrypted letters appear inside Kithkeep. Everything here is encrypted locally in your browser before saving.\n\n1. Use the Emergency Binder cover sheet for physical orientation.\n2. Keep guardian shares stored separately.\n',
    },
    {
      title: 'Sample financial & policy reference',
      category: 'Financial & Legal',
      pinned: false,
      content: 'Institution: Example Community Credit Union (Checking & Savings)\nLife Insurance: Policy #EX-90421 (Annual statement in home filing cabinet)\nAttorney: Sample & Associates Estate Law\n',
    },
  ],
  contacts: [
    { name: 'Elena Vance', role: 'Executor', phone: '+1 (555) 014-2890', email: 'elena@example.org', notes: 'Holds location instructions for physical estate binder.' },
    { name: 'Marcus Thorne, Esq.', role: 'Estate Attorney', phone: '+1 (555) 019-4410', email: 'mthorne@example-law.org', notes: 'Original signed will kept in firm vault.' },
  ],
};

export function buildOnboardingSteps({ itemCount = 0, wishCompleted = 0, contactCount = 0, guardianCount = 0, hasBackup = false }) {
  const steps = [
    { id: 'vault', label: 'Save your first document or encrypted note', done: itemCount > 0, view: 'vault', cta: 'Open vault' },
    { id: 'legacy', label: 'Document a wish or add an emergency contact', done: wishCompleted > 0 || contactCount > 0, view: 'legacy', cta: 'Legacy plan' },
    { id: 'guardians', label: 'Set up 3 trusted recovery guardians', done: guardianCount === 3, view: 'guardians', cta: 'Set up guardians' },
    { id: 'backup', label: 'Export your first encrypted JSON backup', done: Boolean(hasBackup), action: 'export-backup', cta: 'Export backup' },
  ];
  const doneCount = steps.filter((s) => s.done).length;
  return { steps, doneCount, total: steps.length, allDone: doneCount === steps.length };
}

export function generateCheckinIcs(descriptor, ownerName = 'Vault Owner') {
  const baseMs = Date.parse(descriptor?.checkInAt || '') || Date.now();
  const days = Number(descriptor?.heartbeatDays) || 30;
  const due = new Date(baseMs + days * 86_400_000);
  const ymd = due.toISOString().slice(0, 10).replace(/-/g, '');
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  const nextDue = new Date(due.getTime() + 86_400_000).toISOString().slice(0, 10).replace(/-/g, '');
  const cleanOwner = String(ownerName || 'Vault Owner').replace(/[\r\n]/g, ' ');
  return [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Kithkeep//Local Legacy Vault//EN',
    'BEGIN:VEVENT',
    `UID:kithkeep-checkin-${ymd}@local`,
    `DTSTAMP:${stamp}`,
    `DTSTART;VALUE=DATE:${ymd}`,
    `DTEND;VALUE=DATE:${nextDue}`,
    'SUMMARY:Kithkeep Vault Check-In & Backup Review',
    `DESCRIPTION:Reminder for ${cleanOwner} to unlock Kithkeep, verify emergency contacts, and export a fresh encrypted backup.`,
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\r\n');
}

export function formatGuardianInviteMessage(guardianName, ownerName = 'I', vaultId = 'KK-0000-0000') {
  return `Hi ${guardianName},\n\nI’m organizing my digital legacy plan using Kithkeep (Vault ID: ${vaultId}) and would like to name you as one of three trusted guardians. Each guardian holds one separate recovery file—none of the three files can open anything alone, and any two together can help my family unlock a backup if ever needed.\n\nWhen I share your file privately, please store it somewhere safe and separate from the other guardians. Thank you for being part of my circle of trust.\n\n— ${ownerName}`;
}
