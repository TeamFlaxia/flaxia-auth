// OIDC signing keys.
//
// Preferred source: the `OIDC_SIGNING_KEYS` Worker secret. It is a JSON object
// mapping an alias (normally the `kid`) to an RSA private JWK, optionally with
// an `active_kid`. D1 keeps only `kid` + `public_jwk` for JWKS publication and
// revocation, so a database read no longer yields a token-signing capability.
//
// The JWK is parsed, never trusted for its `kid`: the `kid` is derived from the
// public JWK exactly as the legacy D1 path derives it, so tokens and JWKS
// always agree. A key may still be revoked through the existing D1 bridge
// route; revoked kids are excluded from both signing and JWKS.
//
// Backwards compatibility: when the secret is unset (local development or an
// existing deployment), the original D1 private-JWK path is used and a warning
// is logged. See docs/auth-migration-security-review.md for the migration.
import { sha256url } from '../util.ts';

const RSA_SIGN_ALG = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;
const PRIVATE_JWK_FIELDS = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']);

export type SigningKey = { kid: string; key: CryptoKey };
export type PublishedKey = { kid: string; jwk: Record<string, unknown> };

type SecretKey = {
  alias: string;
  kid: string;
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
};
type ParsedSecret = { activeKid: string | null; keys: SecretKey[] };

let warnedD1Fallback = false;
let warnedLegacyD1PrivateKeys = false;

function warnD1Fallback(): void {
  if (warnedD1Fallback) return;
  warnedD1Fallback = true;
  console.warn('[oauth] OIDC_SIGNING_KEYS is not set; falling back to the legacy D1-stored private JWK. Provision the Worker secret and clear private_jwk in D1 (see docs/auth-migration-security-review.md).');
}

function warnLegacyD1PrivateKeys(): void {
  if (warnedLegacyD1PrivateKeys) return;
  warnedLegacyD1PrivateKeys = true;
  console.warn('[oauth] OIDC_SIGNING_KEYS is set but D1 still contains private JWKs; clear the private_jwk column once the secret is verified.');
}

function stripPrivateMaterial(jwk: Record<string, unknown>): Record<string, unknown> {
  const publicJwk: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(jwk)) {
    if (!PRIVATE_JWK_FIELDS.has(name)) publicJwk[name] = value;
  }
  return publicJwk;
}

function publicJwkOf(jwk: JsonWebKey): JsonWebKey {
  if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
    throw new Error('OIDC_SIGNING_KEYS entries must be RSA JWKs');
  }
  // Keep the same field order as `crypto.subtle.exportKey('jwk', publicKey)`
  // so the derived kid matches the one published by the legacy D1 path.
  return { kty: 'RSA', n: jwk.n, e: jwk.e };
}

export async function kidForJwk(jwk: JsonWebKey): Promise<string> {
  return sha256url(JSON.stringify(jwk));
}

async function importSigningKey(jwk: JsonWebKey | string): Promise<CryptoKey> {
  const parsed = typeof jwk === 'string' ? JSON.parse(jwk) as JsonWebKey : jwk;
  return crypto.subtle.importKey('jwk', parsed, RSA_SIGN_ALG, false, ['sign']);
}

/** Parse the secret binding. Accepts `{ active_kid, keys: { kid: privateJwk } }` and a bare `{ kid: privateJwk }`. */
export async function parseSigningKeySecret(secret: string): Promise<ParsedSecret> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(secret);
  } catch {
    throw new Error('OIDC_SIGNING_KEYS is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('OIDC_SIGNING_KEYS must be a JSON object');
  }
  const root = parsed as Record<string, unknown>;
  const nested = root.keys;
  const source = nested && typeof nested === 'object' && !Array.isArray(nested)
    ? nested as Record<string, unknown>
    : root;
  const activeKid = typeof root.active_kid === 'string' && root.active_kid ? root.active_kid : null;
  const keys: SecretKey[] = [];
  for (const [alias, value] of Object.entries(source)) {
    if (alias === 'active_kid' || alias === 'keys') continue;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error(`OIDC_SIGNING_KEYS entry ${alias} is not a JWK`);
    }
    const jwk = value as JsonWebKey;
    if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string' || typeof jwk.d !== 'string') {
      throw new Error(`OIDC_SIGNING_KEYS entry ${alias} is not an RSA private JWK`);
    }
    const publicJwk = publicJwkOf(jwk);
    keys.push({ alias, kid: await kidForJwk(publicJwk), privateJwk: jwk, publicJwk });
  }
  if (keys.length === 0) throw new Error('OIDC_SIGNING_KEYS contains no signing key');
  return { activeKid, keys };
}

function secretFromEnv(env: Env): string {
  return typeof env.OIDC_SIGNING_KEYS === 'string' ? env.OIDC_SIGNING_KEYS.trim() : '';
}

/**
 * The original D1-backed path, kept verbatim for environments without the
 * secret. `INSERT OR IGNORE` plus the re-read below preserves e8cc887: two
 * concurrent first-use requests must sign with the key that is actually
 * published, never with a losing in-memory pair.
 */
async function signingKeyFromD1(db: D1Database): Promise<SigningKey> {
  const active = await db.prepare('SELECT kid, private_jwk FROM oauth_signing_keys WHERE revoked_at IS NULL ORDER BY created_at DESC LIMIT 1')
    .first<{ kid: string; private_jwk: string }>();
  if (active?.private_jwk) return { kid: active.kid, key: await importSigningKey(active.private_jwk) };

  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey;
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey) as JsonWebKey;
  const kid = await kidForJwk(publicJwk);
  await db.prepare('INSERT OR IGNORE INTO oauth_signing_keys (kid, public_jwk, private_jwk, created_at) VALUES (?, ?, ?, ?)')
    .bind(kid, JSON.stringify(publicJwk), JSON.stringify(privateJwk), new Date().toISOString()).run();

  // Two requests may generate a key at the same time. `INSERT OR IGNORE`
  // leaves the first row in place, so sign with the key that is actually
  // published instead of the losing in-memory pair. Otherwise the ID token
  // names a `kid` that JWKS does not contain.
  const stored = await db.prepare('SELECT kid, private_jwk FROM oauth_signing_keys WHERE kid = ?')
    .bind(kid).first<{ kid: string; private_jwk: string }>();
  if (!stored?.private_jwk) throw new Error('OAuth signing key could not be initialized');
  return { kid: stored.kid, key: await importSigningKey(stored.private_jwk) };
}

/** Choose the signing key and make sure its public half is published for JWKS. */
export async function signingKey(env: Env, db: D1Database): Promise<SigningKey> {
  const secret = secretFromEnv(env);
  if (!secret) {
    warnD1Fallback();
    return signingKeyFromD1(db);
  }

  const parsed = await parseSigningKeySecret(secret);
  const rows = await db.prepare('SELECT kid, revoked_at, private_jwk FROM oauth_signing_keys')
    .all<{ kid: string; revoked_at: string | null; private_jwk: string }>();
  const known = new Set((rows.results ?? []).map(row => row.kid));
  const revoked = new Set((rows.results ?? []).filter(row => row.revoked_at).map(row => row.kid));
  if ((rows.results ?? []).some(row => row.private_jwk)) warnLegacyD1PrivateKeys();

  // D1 holds kid + public JWK only. Inserting the public half here means a
  // newly provisioned or rotated secret key is immediately visible in JWKS,
  // even before the first ID token is issued.
  const missing = parsed.keys.filter(key => !known.has(key.kid));
  if (missing.length) {
    const now = new Date().toISOString();
    await db.batch(missing.map(key => db.prepare(
      'INSERT OR IGNORE INTO oauth_signing_keys (kid, public_jwk, private_jwk, created_at) VALUES (?, ?, ?, ?)')
      .bind(key.kid, JSON.stringify(key.publicJwk), '', now)));
  }

  const available = parsed.keys.filter(key => !revoked.has(key.kid));
  if (available.length === 0) throw new Error('All OIDC signing keys in OIDC_SIGNING_KEYS are revoked');
  let active = available[0];
  if (parsed.activeKid) {
    const requested = available.find(key => key.alias === parsed.activeKid || key.kid === parsed.activeKid);
    if (!requested) {
      console.warn(`[oauth] active OIDC signing key ${parsed.activeKid} is unknown or revoked; using ${active.kid}`);
    } else {
      active = requested;
    }
  }
  return { kid: active.kid, key: await importSigningKey(active.privateJwk) };
}

/** Public keys for the JWKS document. Never returns private JWK material. */
export async function publishedSigningKeys(env: Env, db: D1Database): Promise<PublishedKey[]> {
  const rows = await db.prepare('SELECT kid, public_jwk, revoked_at FROM oauth_signing_keys ORDER BY created_at DESC')
    .all<{ kid: string; public_jwk: string; revoked_at: string | null }>();
  const keys: PublishedKey[] = [];
  const known = new Set<string>();
  const revoked = new Set<string>();
  for (const row of rows.results ?? []) {
    if (row.revoked_at) {
      revoked.add(row.kid);
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(row.public_jwk);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
    keys.push({ kid: row.kid, jwk: stripPrivateMaterial(parsed as Record<string, unknown>) });
    known.add(row.kid);
  }

  const secret = secretFromEnv(env);
  if (!secret) return keys;
  // A provisioned secret is authoritative even if the Worker has not issued a
  // token yet, so merge its public halves into the document as well.
  const parsed = await parseSigningKeySecret(secret);
  for (const key of parsed.keys) {
    if (known.has(key.kid) || revoked.has(key.kid)) continue;
    keys.push({ kid: key.kid, jwk: stripPrivateMaterial(key.publicJwk as unknown as Record<string, unknown>) });
    known.add(key.kid);
  }
  return keys;
}
