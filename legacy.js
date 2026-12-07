export const ASSET_PATHS = {
  hero: '/src/assets/images/hero_legacy_sanctuary_1796613571370.jpg',
  vault: '/src/assets/images/vault_keepsake_documents_1796613572062.jpg',
  guardians: '/src/assets/images/guardian_circle_trust_1796613572581.jpg',
  recovery: '/src/assets/images/recovery_ceremony_key_1796613572321.jpg',
  legacy: '/src/assets/images/legacy_wishes_journal_1796613573762.jpg',
  safety: '/src/assets/images/safety_checkup_shield_1796613574161.jpg',
};

export const LEGACY_TEMPLATES = [
  {
    id: 'letter-loved-ones',
    title: 'Letter to my loved ones',
    category: 'Personal note',
    summary: 'Personal words, gratitude, and practical reassurance for family and close friends.',
    body: `Dear family and friends,\n\nIf you are reading this, I wanted you to have everything organized in one calm place.\n\n1. Take your time. Nothing urgent needs to be decided on day one.\n2. Contact my guardians together so two recovery shares are available if you need anything from this vault.\n3. Key personal wishes and keepsake notes are listed inside this folder.\n\nWith love,\n`,
  },
  {
    id: 'financial-inventory',
    title: 'Financial & account map',
    category: 'Financial & Legal',
    summary: 'Institutions, policy numbers, and where statements live—without storing raw bank PINs.',
    body: `FINANCIAL & ACCOUNT MAP (Reference Only)\n\nPrimary Checking & Savings:\n- Institution:\n- Branch / Contact:\n- Account type (last 4 digits):\n\nRetirement / Investments:\n- Provider:\n- Beneficiary designation verified:\n\nLife & Health Insurance:\n- Insurer & Policy #:\n- Agent phone / email:\n\nRecurring Bills to Review or Pause:\n- Mortgage / Rent:\n- Utilities:\n`,
  },
  {
    id: 'legal-deeds-checklist',
    title: 'Will, deeds & legal records',
    category: 'Financial & Legal',
    summary: 'Physical binder locations for signed wills, titles, birth certificates, and attorneys.',
    body: `PHYSICAL DOCUMENTS & LEGAL RECORDS\n\nSigned Will / Estate Plan:\n- Original document location:\n- Estate attorney name & firm:\n\nIdentity & Vital Records:\n- Passport / Birth certificate / Marriage record location:\n\nProperty & Vehicle Titles:\n- Home deed / Lease agreement:\n- Vehicle title & registration:\n\nSafe Deposit Box (if applicable):\n- Bank branch & key location:\n`,
  },
  {
    id: 'medical-directives',
    title: 'Healthcare & care directives',
    category: 'Medical & Wishes',
    summary: 'Healthcare proxy, physician contact, allergies, medications, and comfort preferences.',
    body: `HEALTHCARE & CARE DIRECTIVES\n\nHealthcare Proxy / Medical Power of Attorney:\n- Primary person:\n- Backup person:\n\nPrimary Care Physician:\n- Doctor & clinic:\n- Phone:\n\nImportant Medical Context:\n- Allergies / Conditions:\n- Advance directive document location:\n`,
  },
  {
    id: 'digital-memorial',
    title: 'Digital life & memorial wishes',
    category: 'Medical & Wishes',
    summary: 'Guidance for email/social legacy contacts, domain renewals, photos, and service preferences.',
    body: `DIGITAL LIFE & MEMORIAL PREFERENCES\n\nPrimary Devices & Recovery:\n- Phone / laptop legacy contact notes:\n- Photo library backup location:\n\nAccounts to Memorialize or Close:\n- Email legacy setting:\n- Social profiles:\n- Domains / subscriptions to cancel:\n\nMemorial & Gathering Wishes:\n- Preferred tone / music / readings:\n- Charitable causes meaningful to me:\n`,
  },
];

export const DEFAULT_WISHES = [
  { id: 'will-location', title: 'Signed will & estate binder location', category: 'Legal', detail: 'Record where original signed legal papers are stored physically.' },
  { id: 'healthcare-proxy', title: 'Healthcare proxy & advance directive', category: 'Medical', detail: 'Name your medical decision-maker and primary physician contact.' },
  { id: 'financial-map', title: 'Bank, insurance & beneficiary inventory', category: 'Financial', detail: 'List institutions and policy references without exposing PINs.' },
  { id: 'guardian-briefing', title: 'Guardians briefed on separate delivery', category: 'Recovery', detail: 'Confirm at least two guardians understand how to combine shares.' },
  { id: 'dependent-care', title: 'Dependents, family & pet care notes', category: 'Care', detail: 'Include routines, vet or school contacts, and immediate care instructions.' },
  { id: 'memorial-preferences', title: 'Memorial & digital legacy preferences', category: 'Personal', detail: 'Share personal wishes for services, photos, and online accounts.' },
];

const safeText = (text = '') => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));

export function mergeWishes(saved = []) {
  const map = new Map((Array.isArray(saved) ? saved : []).map((item) => [item.id, item]));
  return DEFAULT_WISHES.map((base) => {
    const existing = map.get(base.id);
    return {
      ...base,
      done: Boolean(existing?.done),
      note: typeof existing?.note === 'string' ? existing.note : '',
      updatedAt: existing?.updatedAt || null,
    };
  });
}

export function summarizeWishes(wishes = []) {
  const merged = mergeWishes(wishes);
  const completed = merged.filter((item) => item.done).length;
  return {
    items: merged,
    completed,
    total: merged.length,
    percent: merged.length ? Math.round((completed / merged.length) * 100) : 0,
  };
}

export function appendAuditEntry(entries = [], action, detail, maxEntries = 40) {
  const list = Array.isArray(entries) ? [...entries] : [];
  list.unshift({
    id: globalThis.crypto?.randomUUID ? globalThis.crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    action: String(action).slice(0, 80),
    detail: String(detail).slice(0, 180),
    at: new Date().toISOString(),
  });
  return list.slice(0, maxEntries);
}

export function renderEncryptionArchitectureSvg() {
  return `<svg class="arch-svg" viewBox="0 0 760 176" role="img" aria-label="Zero-knowledge client encryption diagram">
    <rect x="1" y="1" width="758" height="174" rx="12" fill="#fbfcfa" stroke="#e4eae2"/>
    <g transform="translate(24,28)">
      <rect x="0" y="12" width="144" height="96" rx="10" fill="#ffffff" stroke="#d9e3d7"/>
      <text x="16" y="40" font-size="11" font-weight="700" fill="#236c57">1. Passphrase</text>
      <text x="16" y="60" font-size="10" fill="#5c6960">PBKDF2-SHA-256</text>
      <text x="16" y="76" font-size="10" fill="#828d85">600,000 iterations</text>
      <text x="16" y="92" font-size="10" fill="#828d85">Never leaves browser</text>
    </g>
    <path d="M174 88 L206 88" stroke="#7aa388" stroke-width="1.8" marker-end="url(#kk-arrow)"/>
    <g transform="translate(212,28)">
      <rect x="0" y="12" width="152" height="96" rx="10" fill="#eaf2e8" stroke="#cfe0cc"/>
      <text x="16" y="40" font-size="11" font-weight="700" fill="#194c40">2. 256-bit Vault Key</text>
      <text x="16" y="60" font-size="10" fill="#3b5446">AES-256-GCM random key</text>
      <text x="16" y="76" font-size="10" fill="#5c7265">Wrapped per device</text>
      <text x="16" y="92" font-size="10" fill="#5c7265">Fresh 96-bit IV / item</text>
    </g>
    <path d="M370 88 L402 88" stroke="#7aa388" stroke-width="1.8" marker-end="url(#kk-arrow)"/>
    <g transform="translate(408,28)">
      <rect x="0" y="12" width="152" height="96" rx="10" fill="#ffffff" stroke="#d9e3d7"/>
      <text x="16" y="40" font-size="11" font-weight="700" fill="#236c57">3. Encrypted Storage</text>
      <text x="16" y="60" font-size="10" fill="#5c6960">Files, notes &amp; titles</text>
      <text x="16" y="76" font-size="10" fill="#828d85">IndexedDB + JSON</text>
      <text x="16" y="92" font-size="10" fill="#828d85">Zero plaintext on disk</text>
    </g>
    <path d="M566 88 L598 88" stroke="#7aa388" stroke-width="1.8" marker-end="url(#kk-arrow)"/>
    <g transform="translate(604,28)">
      <rect x="0" y="12" width="132" height="96" rx="10" fill="#f4f2eb" stroke="#e5dfd0"/>
      <text x="16" y="40" font-size="11" font-weight="700" fill="#4f4833">4. 2-of-3 Recovery</text>
      <text x="16" y="60" font-size="10" fill="#6f6955">Shamir GF(2⁸) split</text>
      <text x="16" y="76" font-size="10" fill="#89826c">Any 2 guardian shares</text>
      <text x="16" y="92" font-size="10" fill="#89826c">Unlock offline backup</text>
    </g>
    <defs>
      <marker id="kk-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 8 5 L 0 9 z" fill="#7aa388"/>
      </marker>
    </defs>
  </svg>`;
}

export function renderShamirDiagramSvg() {
  return `<svg class="arch-svg" viewBox="0 0 680 156" role="img" aria-label="2-of-3 Shamir guardian share recovery diagram">
    <rect x="1" y="1" width="678" height="154" rx="12" fill="#fbfcfa" stroke="#e4eae2"/>
    <g transform="translate(22,22)">
      <rect x="0" y="0" width="168" height="32" rx="8" fill="#ffffff" stroke="#dce4da"/>
      <text x="14" y="20" font-size="11" font-weight="600" fill="#2b3d32">Guardian 1 · Share A</text>
      <rect x="0" y="40" width="168" height="32" rx="8" fill="#ffffff" stroke="#dce4da"/>
      <text x="14" y="60" font-size="11" font-weight="600" fill="#2b3d32">Guardian 2 · Share B</text>
      <rect x="0" y="80" width="168" height="32" rx="8" fill="#f6f7f4" stroke="#e6ebe4" stroke-dasharray="4 3"/>
      <text x="14" y="100" font-size="11" fill="#7c877f">Guardian 3 · Optional</text>
    </g>
    <path d="M196 38 C240 38, 240 78, 276 78" fill="none" stroke="#236c57" stroke-width="1.8"/>
    <path d="M196 78 L276 78" fill="none" stroke="#236c57" stroke-width="1.8"/>
    <g transform="translate(280,36)">
      <rect x="0" y="0" width="174" height="84" rx="10" fill="#eaf2e8" stroke="#c8dcc6"/>
      <text x="16" y="28" font-size="11" font-weight="700" fill="#194c40">Local Combination</text>
      <text x="16" y="47" font-size="10" fill="#466253">Lagrange interpolation</text>
      <text x="16" y="63" font-size="10" fill="#466253">over GF(2⁸) in browser</text>
    </g>
    <path d="M460 78 L502 78" fill="none" stroke="#236c57" stroke-width="1.8"/>
    <g transform="translate(506,36)">
      <rect x="0" y="0" width="152" height="84" rx="10" fill="#ffffff" stroke="#d9e3d7"/>
      <text x="16" y="28" font-size="11" font-weight="700" fill="#236c57">Vault Reopened</text>
      <text x="16" y="47" font-size="10" fill="#5c6960">Decrypts backup items</text>
      <text x="16" y="63" font-size="10" fill="#5c6960">Set a new passphrase</text>
    </g>
  </svg>`;
}

export function renderCategoryEmblemSvg(category = 'File') {
  const key = String(category).toLowerCase();
  if (key.includes('note') || key.includes('letter')) {
    return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>';
  }
  if (key.includes('image')) {
    return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/></svg>';
  }
  if (key.includes('financial') || key.includes('legal')) {
    return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 21h18"/><path d="M5 21V7l7-4 7 4v14"/><path d="M9 21v-6h6v6"/></svg>';
  }
  if (key.includes('medical') || key.includes('wish')) {
    return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z"/></svg>';
  }
  return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/></svg>';
}

export function renderEmergencyBinderCrestSvg() {
  return `<svg width="42" height="42" viewBox="0 0 44 44" fill="none" aria-hidden="true">
    <rect x="1" y="1" width="42" height="42" rx="11" fill="#eaf2e8" stroke="#c8dcc6"/>
    <path d="M22 10 L32 14.5 V22 C32 28.2 27.6 32.8 22 34.5 C16.4 32.8 12 28.2 12 22 V14.5 L22 10Z" stroke="#236c57" stroke-width="1.8" fill="#ffffff"/>
    <circle cx="22" cy="20" r="2.5" fill="#236c57"/>
    <path d="M22 22.5 V27" stroke="#236c57" stroke-width="1.8" stroke-linecap="round"/>
  </svg>`;
}

export function renderLegacyPlanPage({ wishes = [], contacts = [], ownerName = 'Vault Owner', vaultId = 'KK-0000-0000', guardians = [], memoryItems = [] }) {
  const summary = summarizeWishes(wishes);
  const wishRows = summary.items.map((wish) => `
    <article class="wish-row ${wish.done ? 'is-done' : ''}">
      <button type="button" class="wish-toggle" data-action="toggle-wish" data-id="${safeText(wish.id)}" aria-pressed="${wish.done ? 'true' : 'false'}" aria-label="Mark ${safeText(wish.title)} ${wish.done ? 'incomplete' : 'complete'}">
        ${wish.done ? '✓' : ''}
      </button>
      <div class="wish-copy">
        <div class="wish-title-line">
          <strong>${safeText(wish.title)}</strong>
          <span class="meta-inline">${safeText(wish.category)}</span>
        </div>
        <small>${safeText(wish.note || wish.detail)}</small>
      </div>
      <button type="button" class="btn btn-secondary btn-compact" data-action="edit-wish" data-id="${safeText(wish.id)}">${wish.note ? 'Edit note' : 'Add note'}</button>
    </article>
  `).join('');

  const contactRows = contacts.length ? contacts.map((contact, idx) => `
    <article class="contact-card">
      <div class="contact-top">
        <span class="guardian-avatar">${safeText((contact.name || 'C').slice(0, 1).toUpperCase())}</span>
        <div class="contact-identity">
          <strong>${safeText(contact.name)}</strong>
          <span class="meta-inline">${safeText(contact.role || 'Trusted contact')}</span>
        </div>
      </div>
      <div class="contact-details">
        ${contact.phone ? `<div>${safeText(contact.phone)}</div>` : ''}
        ${contact.email ? `<div>${safeText(contact.email)}</div>` : ''}
        ${contact.notes ? `<div class="contact-note">${safeText(contact.notes)}</div>` : ''}
      </div>
      <div class="contact-actions">
        <button type="button" class="btn btn-secondary btn-compact" data-action="edit-contact" data-id="${idx}">Edit</button>
        <button type="button" class="btn btn-quiet btn-compact" data-action="delete-contact" data-id="${idx}">Remove</button>
      </div>
    </article>
  `).join('') : `<div class="empty-state"><div class="empty-icon">☎</div><strong>No emergency contacts added yet</strong><p>Store your executor, estate attorney, physician, or family point of contact—encrypted inside your vault.</p><button type="button" class="btn btn-secondary" data-action="add-contact">Add first contact</button></div>`;

  return `
    <div class="page-heading">
      <div>
        <div class="eyebrow">Legacy Plan &amp; Wishes</div>
        <h1>Clear guidance for the people you trust.</h1>
        <p>Organize your practical wishes, trusted professional contacts, and a printable emergency binder cover sheet.</p>
      </div>
      <div class="heading-actions">
        <button type="button" class="btn btn-secondary" data-action="open-binder">Print emergency binder</button>
        <button type="button" class="btn btn-primary" data-action="add-contact">＋ Add contact</button>
      </div>
    </div>

    <section class="editorial-split">
      <div class="editorial-media">
        <img src="${ASSET_PATHS.legacy}" alt="Open linen heirloom journal with fountain pen on a sunlit wooden desk" referrerpolicy="no-referrer" onerror="this.style.display='none'">
        <div class="media-fallback">Heirloom Journal</div>
      </div>
      <div class="editorial-body">
        <div class="eyebrow">Readiness Overview</div>
        <h2>${summary.completed} of ${summary.total} legacy items documented</h2>
        <p>Your wishes checklist and contact directory are encrypted locally under your vault key—never stored in plaintext or sent to a server.</p>
        <div class="safety-meter" style="margin:14px 0 10px"><span style="width:${summary.percent}%"></span></div>
        <div class="meta-row-clean">
          <span>Vault ID ${safeText(vaultId)}</span>
          <span aria-hidden="true">·</span>
          <span>${contacts.length} emergency ${contacts.length === 1 ? 'contact' : 'contacts'}</span>
          <span aria-hidden="true">·</span>
          <span>${guardians.length} ${guardians.length === 1 ? 'guardian' : 'guardians'}</span>
          <span aria-hidden="true">·</span>
          <span>${memoryItems.length} vault ${memoryItems.length === 1 ? 'keepsake' : 'keepsakes'}</span>
        </div>
        <div class="editorial-actions">
          <button type="button" class="btn btn-secondary" data-action="open-binder">Preview printable binder</button>
          <button type="button" class="btn btn-quiet" data-view="vault">Open vault templates →</button>
        </div>
      </div>
    </section>

    <section class="panel" style="margin-bottom:18px">
      <div class="panel-head">
        <h3>Wishes &amp; practical directives checklist</h3>
        <span class="field-help tabular-nums">${summary.percent}% complete</span>
      </div>
      <div class="wish-list">${wishRows}</div>
    </section>

    <div class="panel-head" style="margin-top:24px">
      <h3>Key contacts &amp; advisors (${safeText(ownerName)})</h3>
      <button type="button" data-action="add-contact">＋ Add contact</button>
    </div>
    <div class="contacts-grid">${contactRows}</div>
  `;
}

export function renderFieldGuideHtml() {
  return `
    <div class="guide-grid">
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.hero}" alt="Calm botanical study desk" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>1. Calm Legacy Workspace</strong><small>Designed for clarity during difficult moments, keeping all files, notes, and plans organized in one quiet space.</small></div>
      </article>
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.vault}" alt="Archival envelopes and sage linen binder" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>2. Encrypted Vault &amp; Templates</strong><small>Store PDFs, images, and guided legacy notes with AES-256-GCM encryption applied before anything reaches disk.</small></div>
      </article>
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.legacy}" alt="Heirloom journal and fountain pen" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>3. Wishes &amp; Emergency Binder</strong><small>Maintain an encrypted checklist, advisor directory, and a redacted printable binder cover sheet for physical safekeeping.</small></div>
      </article>
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.guardians}" alt="Two hands passing a sealed envelope" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>4. Circle of Trust Guardians</strong><small>Split your recovery key across three trusted people and track delivery confirmation for each individual share.</small></div>
      </article>
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.recovery}" alt="Brass mechanical key beside linen ledger" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>5. 2-of-3 Recovery Ceremony</strong><small>Any two distinct shares reconstruct access locally alongside your encrypted JSON backup—no central server needed.</small></div>
      </article>
      <article class="guide-card">
        <div class="guide-thumb"><img src="${ASSET_PATHS.safety}" alt="Brass compass and folded safety checklist" referrerpolicy="no-referrer" onerror="this.style.display='none'"></div>
        <div class="guide-copy"><strong>6. Safety Checkup &amp; Integrity</strong><small>Verify encrypted record integrity, rotate your passphrase without breaking guardian shares, and schedule check-in reminders.</small></div>
      </article>
    </div>
    <div class="guide-diagrams">
      <article class="guide-diagram-card">
        <img src="/src/assets/images/encryption_pipeline_diagram.svg" alt="Kithkeep zero-knowledge client encryption pipeline" referrerpolicy="no-referrer">
      </article>
      <article class="guide-diagram-card">
        <img src="/src/assets/images/shamir_recovery_diagram.svg" alt="2-of-3 Shamir guardian threshold recovery diagram" referrerpolicy="no-referrer">
      </article>
      <article class="guide-diagram-card">
        <img src="/src/assets/images/vault_categories_emblems.svg" alt="Vault categories and guided legacy templates overview" referrerpolicy="no-referrer">
      </article>
      <article class="guide-diagram-card">
        <img src="/src/assets/images/emergency_binder_crest.svg" alt="Printable emergency binder and guardian packet overview" referrerpolicy="no-referrer">
      </article>
    </div>
  `;
}
