import assert from 'node:assert/strict';
import { test } from 'node:test';
import { validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { createVaultEnvelope, generateVaultRecoveryPhrase, VAULT_KDF_PARAMS } from '../src/web/vault.ts';

const enc = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const dec = (value: string): Uint8Array => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));

async function openWithSecret(secret: string, wrapped: string, salt: string, context: string): Promise<Uint8Array> {
  const [ivB64, dataB64] = wrapped.split('.');
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: dec(salt) as BufferSource,
      iterations: VAULT_KDF_PARAMS.iterations,
      hash: 'SHA-256',
    },
    material,
    256,
  );
  const key = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: dec(ivB64) as BufferSource, additionalData: new TextEncoder().encode(context) },
    key,
    dec(dataB64) as BufferSource,
  );
  return new Uint8Array(plain);
}

test('vault recovery phrase is a valid 24-word BIP-39 mnemonic', () => {
  const phrase = generateVaultRecoveryPhrase();
  assert.equal(phrase.split(' ').length, 24);
  assert.equal(validateMnemonic(phrase, wordlist), true);
});

test('createVaultEnvelope wraps one VK under both password and recovery phrase', async () => {
  const phrase = generateVaultRecoveryPhrase();
  const password = 'correct horse battery staple';
  const envelope = await createVaultEnvelope(password, phrase);

  assert.equal(dec(envelope.salt).length, 16);
  assert.equal(dec(envelope.recovery_salt).length, 16);
  assert.notEqual(envelope.salt, envelope.recovery_salt);
  assert.deepEqual(envelope.kdf_params, VAULT_KDF_PARAMS);
  assert.match(envelope.wrapped_vk, /^[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/);
  assert.match(envelope.recovery_blob, /^[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/);

  const fromPassword = await openWithSecret(password, envelope.wrapped_vk, envelope.salt, 'flaxia.vault.vk.v1');
  const fromPhrase = await openWithSecret(
    phrase,
    envelope.recovery_blob,
    envelope.recovery_salt,
    'flaxia.vault.vk.recovery.v1',
  );
  assert.equal(fromPassword.length, 32);
  assert.deepEqual(fromPassword, fromPhrase, 'both paths must unlock the same vault key');
  await assert.rejects(() => openWithSecret('wrong password', envelope.wrapped_vk, envelope.salt, 'flaxia.vault.vk.v1'));
});
