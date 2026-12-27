// Client-side Vault envelope provisioning for the Auth sign-up/login UI.
//
// The server never sees a password, KEK, REK or VK. This module derives the
// password and recovery wrappings in the browser and returns only the opaque
// envelope that POST /api/vault/keys stores. The formats and AAD contexts must
// match shared/vault/primitives.ts in Flaxia.
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

export const VAULT_KDF_PARAMS = { alg: 'PBKDF2-SHA256', iterations: 600_000 } as const;

const VAULT_KEY_BYTES = 32;
const VAULT_SALT_BYTES = 16;
const VAULT_IV_BYTES = 12;
const CONTEXT_VK_PASSWORD = 'flaxia.vault.vk.v1';
const CONTEXT_VK_RECOVERY = 'flaxia.vault.vk.recovery.v1';

export type VaultKdfParams = { alg: 'PBKDF2-SHA256'; iterations: number };

export interface VaultEnvelope {
  salt: string;
  recovery_salt: string;
  kdf_params: VaultKdfParams;
  wrapped_vk: string;
  recovery_blob: string;
}

function encodeB64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length)) as Uint8Array<ArrayBuffer>;
}

async function deriveKeyBits(secret: string, salt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret) as BufferSource,
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: VAULT_KDF_PARAMS.iterations,
      hash: 'SHA-256',
    },
    material,
    256,
  );
  return new Uint8Array(bits);
}

async function wrapVaultKey(vk: Uint8Array<ArrayBuffer>, secret: string, salt: Uint8Array<ArrayBuffer>, context: string): Promise<string> {
  const bits = await deriveKeyBits(secret, salt);
  const key = await crypto.subtle.importKey('raw', bits as BufferSource, 'AES-GCM', false, ['encrypt']);
  const iv = randomBytes(VAULT_IV_BYTES);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: new TextEncoder().encode(context) },
    key,
    vk as BufferSource,
  );
  return `${encodeB64(iv)}.${encodeB64(new Uint8Array(ciphertext))}`;
}

/** 24 BIP-39 words — doubles as the account recovery code and the vault REK input. */
export function generateVaultRecoveryPhrase(): string {
  return generateMnemonic(wordlist, 256);
}

/** Derive the opaque envelope stored by Auth. VK exists only in this call. */
export async function createVaultEnvelope(password: string, recoveryPhrase: string): Promise<VaultEnvelope> {
  const phrase = recoveryPhrase.normalize('NFKD').trim().split(/\s+/u).filter(Boolean).join(' ');
  if (!phrase) throw new Error('recovery phrase is required');
  const vk = randomBytes(VAULT_KEY_BYTES);
  const salt = randomBytes(VAULT_SALT_BYTES);
  const recoverySalt = randomBytes(VAULT_SALT_BYTES);
  try {
    return {
      salt: encodeB64(salt),
      recovery_salt: encodeB64(recoverySalt),
      kdf_params: { ...VAULT_KDF_PARAMS },
      wrapped_vk: await wrapVaultKey(vk, password, salt, CONTEXT_VK_PASSWORD),
      recovery_blob: await wrapVaultKey(vk, phrase, recoverySalt, CONTEXT_VK_RECOVERY),
    };
  } finally {
    vk.fill(0);
  }
}
