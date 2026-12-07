const encoder = new TextEncoder();
const decoder = new TextDecoder();
export const PBKDF2_ITERATIONS = 600_000;
const toHex = (bytes) => [...new Uint8Array(bytes)].map((value) => value.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => {
  if (typeof hex !== 'string' || hex.length % 2 || !/^[0-9a-f]+$/i.test(hex)) throw new Error('Invalid hexadecimal data.');
  return Uint8Array.from(hex.match(/.{2}/g), (part) => Number.parseInt(part, 16));
};
export const randomHex = (size) => toHex(crypto.getRandomValues(new Uint8Array(size)));

async function passwordKey(password, saltHex) {
  if (!globalThis.crypto?.subtle) throw new Error('Secure browser cryptography is unavailable. Open Kithkeep on localhost or HTTPS.');
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: fromHex(saltHex), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function createVaultKeys(password) {
  const salt = randomHex(16);
  const wrappingIv = crypto.getRandomValues(new Uint8Array(12));
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const kek = await passwordKey(password, salt);
  const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrappingIv }, kek, raw);
  const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  raw.fill(0);
  return { key, descriptor: { version: 1, salt, wrappingIv: toHex(wrappingIv), wrappedKey: toHex(wrapped), iterations: PBKDF2_ITERATIONS, createdAt: new Date().toISOString(), heartbeatDays: 30, checkInAt: new Date().toISOString(), autoLockMinutes: 15 } };
}
export async function unlockVault(password, descriptor) {
  if (!descriptor || descriptor.version !== 1 || descriptor.iterations !== PBKDF2_ITERATIONS) throw new Error('This vault backup uses an unsupported format.');
  const kek = await passwordKey(password, descriptor.salt);
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(descriptor.wrappingIv) }, kek, fromHex(descriptor.wrappedKey));
  const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  new Uint8Array(raw).fill(0);
  return key;
}
export async function wrapRawVaultKey(password, rawHex) {
  const salt = randomHex(16);
  const wrappingIv = crypto.getRandomValues(new Uint8Array(12));
  const kek = await passwordKey(password, salt);
  const raw = fromHex(rawHex);
  const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrappingIv }, kek, raw);
  raw.fill(0);
  return { salt, wrappingIv: toHex(wrappingIv), wrappedKey: toHex(wrapped), iterations: PBKDF2_ITERATIONS };
}
export async function rewrapVaultKeyWithCurrentPassword(currentPassword, newPassword, descriptor) {
  if (!descriptor || descriptor.version !== 1 || descriptor.iterations !== PBKDF2_ITERATIONS) throw new Error('This vault descriptor uses an unsupported format.');
  const currentKek = await passwordKey(currentPassword, descriptor.salt);
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(descriptor.wrappingIv) }, currentKek, fromHex(descriptor.wrappedKey)));
  try {
    const salt = randomHex(16);
    const wrappingIv = crypto.getRandomValues(new Uint8Array(12));
    const nextKek = await passwordKey(newPassword, salt);
    const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrappingIv }, nextKek, raw);
    return { salt, wrappingIv: toHex(wrappingIv), wrappedKey: toHex(wrapped), iterations: PBKDF2_ITERATIONS };
  } finally {
    raw.fill(0);
  }
}
export function vaultIdentifier(descriptor) {
  const salt = typeof descriptor?.salt === 'string' ? descriptor.salt.toUpperCase() : '00000000';
  return `KK-${salt.slice(0, 4)}-${salt.slice(4, 8)}`;
}
export async function encryptBytes(bytes, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return { iv: toHex(iv), ciphertext };
}
export async function decryptBytes(ciphertext, ivHex, key) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(ivHex) }, key, ciphertext);
}
export async function encryptText(text, key) {
  const encrypted = await encryptBytes(encoder.encode(text), key);
  return { iv: encrypted.iv, ciphertext: toHex(encrypted.ciphertext) };
}
export async function decryptText(record, key) {
  return decoder.decode(await decryptBytes(fromHex(record.ciphertext), record.iv, key));
}

// Shamir sharing over GF(2^8) with the AES irreducible polynomial.
// Each byte of the 256-bit vault key is shared as an independent polynomial.
const gfMul = (a, b) => {
  let result = 0;
  while (b) {
    if (b & 1) result ^= a;
    a <<= 1;
    if (a & 0x100) a ^= 0x11b;
    b >>>= 1;
  }
  return result;
};
const gfPow = (a, power) => {
  let result = 1;
  while (power) {
    if (power & 1) result = gfMul(result, a);
    a = gfMul(a, a);
    power >>>= 1;
  }
  return result;
};
const gfInv = (a) => { if (!a) throw new Error('Cannot divide by zero in share reconstruction.'); return gfPow(a, 254); };

export function splitSecret(secretHex, total = 3, threshold = 2) {
  const secret = fromHex(secretHex);
  if (secret.length !== 32) throw new Error('Vault keys must be exactly 32 bytes.');
  if (!Number.isInteger(total) || !Number.isInteger(threshold) || threshold < 2 || threshold > total || total > 16) throw new Error('Choose a threshold from 2 to the number of shares (maximum 16).');
  const coefficients = Array.from({ length: secret.length }, () => {
    const row = new Uint8Array(threshold); crypto.getRandomValues(row); return row;
  });
  coefficients.forEach((row, index) => { row[0] = secret[index]; });
  return Array.from({ length: total }, (_, index) => {
    const x = index + 1;
    const share = new Uint8Array(secret.length);
    for (let byte = 0; byte < secret.length; byte++) {
      let y = coefficients[byte][threshold - 1];
      for (let degree = threshold - 2; degree >= 0; degree--) y = gfMul(y, x) ^ coefficients[byte][degree];
      share[byte] = y;
    }
    return `KK1-${x.toString(16).padStart(2, '0')}-${toHex(share)}`;
  });
}
export async function splitVaultKeyForGuardians(password, descriptor, total = 3, threshold = 2) {
  const kek = await passwordKey(password, descriptor.salt);
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(descriptor.wrappingIv) }, kek, fromHex(descriptor.wrappedKey)));
  try { return splitSecret(toHex(raw), total, threshold); }
  finally { raw.fill(0); }
}
export function combineShares(inputShares) {
  if (!Array.isArray(inputShares) || inputShares.length < 2 || inputShares.length > 16) throw new Error('Enter at least two guardian shares.');
  const shares = inputShares.map((input) => {
    const match = /^KK1-([0-9a-f]{2})-([0-9a-f]{64})$/i.exec(input.trim());
    if (!match) throw new Error('A guardian share is invalid or incomplete.');
    const x = Number.parseInt(match[1], 16);
    if (x < 1) throw new Error('A guardian share has an invalid ID.');
    return { x, y: fromHex(match[2]) };
  });
  if (new Set(shares.map((share) => share.x)).size !== shares.length) throw new Error('Use distinct guardian shares.');
  const secret = new Uint8Array(32);
  for (let byte = 0; byte < secret.length; byte++) {
    let value = 0;
    for (let i = 0; i < shares.length; i++) {
      let basis = 1;
      for (let j = 0; j < shares.length; j++) if (i !== j) basis = gfMul(basis, gfMul(shares[j].x, gfInv(shares[i].x ^ shares[j].x)));
      value ^= gfMul(shares[i].y[byte], basis);
    }
    secret[byte] = value;
  }
  return toHex(secret);
}
export async function importRawKey(hex) {
  const raw = fromHex(hex);
  if (raw.length !== 32) throw new Error('Reconstructed key has an unexpected length.');
  const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  raw.fill(0);
  return key;
}

export function bytesToBase64(bytes) {
  const view = new Uint8Array(bytes); let binary = '';
  for (let offset = 0; offset < view.length; offset += 0x8000) binary += String.fromCharCode(...view.subarray(offset, offset + 0x8000));
  return btoa(binary);
}
export function base64ToBytes(value) {
  const binary = atob(value); return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
