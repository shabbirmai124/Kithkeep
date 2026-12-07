import test from 'node:test';
import assert from 'node:assert/strict';
const { createVaultKeys, unlockVault, wrapRawVaultKey, rewrapVaultKeyWithCurrentPassword, vaultIdentifier, encryptBytes, decryptBytes, splitSecret, combineShares, splitVaultKeyForGuardians, importRawKey } = await import('../crypto.js');

test('vault key is wrapped by the passphrase and can be rewrapped', async () => {
  const { key, descriptor } = await createVaultKeys('this is a strong test passphrase');
  const unlocked = await unlockVault('this is a strong test passphrase', descriptor);
  const bytes = new TextEncoder().encode('private family note');
  const encrypted = await encryptBytes(bytes, key);
  assert.equal(new TextDecoder().decode(await decryptBytes(encrypted.ciphertext, encrypted.iv, unlocked)), 'private family note');
  await assert.rejects(unlockVault('incorrect passphrase', descriptor));
  const shares = await splitVaultKeyForGuardians('this is a strong test passphrase', descriptor);
  const recoveredHex = combineShares([shares[0], shares[2]]);
  const wrapping = await wrapRawVaultKey('a newly chosen passphrase', recoveredHex);
  assert.equal(new TextDecoder().decode(await decryptBytes(encrypted.ciphertext, encrypted.iv, await unlockVault('a newly chosen passphrase', { ...descriptor, ...wrapping }))), 'private family note');
});

test('passphrase rotation preserves encrypted data and guardian shares while invalidating old passphrase', async () => {
  const { key, descriptor } = await createVaultKeys('initial strong passphrase');
  const encrypted = await encryptBytes(new TextEncoder().encode('keepsake'), key);
  const shares = await splitVaultKeyForGuardians('initial strong passphrase', descriptor);
  await assert.rejects(rewrapVaultKeyWithCurrentPassword('wrong passphrase', 'brand new strong passphrase', descriptor));
  const rotated = await rewrapVaultKeyWithCurrentPassword('initial strong passphrase', 'brand new strong passphrase', descriptor);
  const nextDescriptor = { ...descriptor, ...rotated };
  await assert.rejects(unlockVault('initial strong passphrase', nextDescriptor));
  const nextKey = await unlockVault('brand new strong passphrase', nextDescriptor);
  assert.equal(new TextDecoder().decode(await decryptBytes(encrypted.ciphertext, encrypted.iv, nextKey)), 'keepsake');
  const recoveredKey = await importRawKey(combineShares([shares[0], shares[1]]));
  assert.equal(new TextDecoder().decode(await decryptBytes(encrypted.ciphertext, encrypted.iv, recoveredKey)), 'keepsake');
  assert.match(vaultIdentifier(nextDescriptor), /^KK-[0-9A-F]{4}-[0-9A-F]{4}$/);
});

test('AES-GCM detects modified ciphertext', async () => {
  const { key } = await createVaultKeys('another strong test passphrase');
  const encrypted = await encryptBytes(new Uint8Array([1, 2, 3, 4]), key);
  const changed = new Uint8Array(encrypted.ciphertext); changed[0] ^= 1;
  await assert.rejects(decryptBytes(changed, encrypted.iv, key));
});

test('any distinct pair of 2-of-3 guardian shares reconstructs the 256-bit secret', async () => {
  const secret = '0123456789abcdef'.repeat(4);
  const shares = splitSecret(secret, 3, 2);
  for (const pair of [[0, 1], [0, 2], [1, 2]]) assert.equal(combineShares(pair.map((index) => shares[index])), secret);
  const recoveredKey = await importRawKey(combineShares([shares[0], shares[2]]));
  const encrypted = await encryptBytes(new TextEncoder().encode('recovered'), recoveredKey);
  assert.equal(new TextDecoder().decode(await decryptBytes(encrypted.ciphertext, encrypted.iv, recoveredKey)), 'recovered');
});

test('guardian share validation rejects duplicates, malformed data, and weak thresholds', () => {
  const shares = splitSecret('a'.repeat(64), 3, 2);
  assert.throws(() => combineShares([shares[0], shares[0]]), /distinct/);
  assert.throws(() => combineShares(['not-a-share', shares[1]]), /invalid/);
  assert.throws(() => splitSecret('a'.repeat(64), 3, 1), /threshold/);
  assert.throws(() => splitSecret('bad', 3, 2), /hexadecimal/);
});

test('independent splits produce different shares', () => {
  const secret = 'abcdef0123456789'.repeat(4);
  assert.notDeepEqual(splitSecret(secret), splitSecret(secret));
});
