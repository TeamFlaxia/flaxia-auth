import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'node:net';

const wrangler = join(process.cwd(), 'node_modules', 'wrangler', 'bin', 'wrangler.js');
const databaseId = '9ad903d0-dd62-4b88-bc98-d078d2176e61';
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const sha256url = async value => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))));
const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

async function freePort() {
  const server = createServer();
  await new Promise((done, fail) => server.once('error', fail).listen(0, '127.0.0.1', done));
  const port = server.address().port;
  await new Promise(done => server.close(done));
  return port;
}

async function waitForHealth(base, process, label, logs) {
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${base}/health`)).ok) return; } catch {}
    if (process.exitCode !== null) break;
    await new Promise(done => setTimeout(done, 100));
  }
  assert.fail(`${label} failed to start: ${logs()}`);
}

async function newSigningKey() {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicOnly = { kty: 'RSA', n: publicJwk.n, e: publicJwk.e };
  return { kid: await sha256url(JSON.stringify(publicOnly)), publicOnly, privateJwk };
}

test('OIDC signing key comes from the Worker secret and JWKS stays public-only', { timeout: 180000 }, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'flaxia-auth-signing-'));
  t.after(async () => { await rm(directory, { recursive: true, force: true }); });

  const oldKey = await newSigningKey();
  const activeKey = await newSigningKey();
  const secret = JSON.stringify({
    active_kid: activeKey.kid,
    keys: { [oldKey.kid]: oldKey.privateJwk, [activeKey.kid]: activeKey.privateJwk },
  });
  const clientSecret = 'signing-client-secret';

  const migration = spawnSync(process.execPath, [wrangler, 'd1', 'migrations', 'apply', 'flaxia-auth-prod', '--local', '--persist-to', directory], { encoding: 'utf8', env: { ...process.env, CI: 'true' } });
  assert.equal(migration.status, 0, migration.stdout + migration.stderr);
  const clientSecretHash = await sha256url(clientSecret);
  const seedSql = `INSERT INTO users (id, username, display_name) VALUES ('signing-user', 'SigningUser', 'Signing User');
    INSERT INTO sessions (id, user_id, expires_at) VALUES ('signing-session', 'signing-user', '2099-01-01T00:00:00.000Z');
    INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, redirect_uris, allowed_scopes, is_confidential, pkce_required, grant_types)
      VALUES ('signing-client', '${clientSecretHash}', 'Signing Client', '["https://client.example/callback"]', '["openid"]', 1, 1, '["authorization_code"]');`;
  const seed = spawnSync(process.execPath, [wrangler, 'd1', 'execute', 'flaxia-auth-prod', '--local', '--persist-to', directory, '--command', seedSql], { encoding: 'utf8', env: { ...process.env, CI: 'true' } });
  assert.equal(seed.status, 0, seed.stdout + seed.stderr);

  const configPath = join(directory, 'wrangler.secret.jsonc');
  await writeFile(configPath, JSON.stringify({
    name: 'flaxia-auth-signing-test',
    main: resolve('src/index.ts'),
    compatibility_date: '2026-10-28',
    assets: { directory: resolve('public'), binding: 'ASSETS' },
    d1_databases: [{ binding: 'DB', database_name: 'flaxia-auth-prod', database_id: databaseId, migrations_dir: resolve('migrations') }],
    // A var is a plain string binding at runtime, which is exactly what a
    // Worker secret looks like to the Worker. The real secret is set with
    // `wrangler secret put` and is never committed.
    vars: { OIDC_SIGNING_KEYS: secret },
  }));

  const query = sql => {
    const result = spawnSync(process.execPath, [wrangler, 'd1', 'execute', 'flaxia-auth-prod', '--local', '--persist-to', directory, '--json', '--command', sql], { encoding: 'utf8', env: { ...process.env, CI: 'true' } });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout)[0].results;
  };

  let logs = '';
  const startWorker = async (name, config, workerLogs) => {
    const port = await freePort();
    const args = [wrangler, 'dev', '--local', '--name', name, '--ip', '127.0.0.1', '--port', String(port), '--inspector-port', '0', '--persist-to', directory];
    if (config) args.push('--config', config);
    const worker = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, CI: 'true' } });
    const collect = data => { workerLogs.value += data; };
    worker.stdout.on('data', collect);
    worker.stderr.on('data', collect);
    const stop = async () => {
      if (worker.exitCode === null) {
        worker.kill('SIGTERM');
        if (worker.exitCode === null) await new Promise(done => worker.once('exit', done));
      }
    };
    t.after(stop);
    const base = `http://127.0.0.1:${port}`;
    await waitForHealth(base, worker, name, () => workerLogs.value);
    return { base, stop };
  };

  const makeClient = base => {
    const ip = '192.0.2.61';
    const cookie = '__Host-flaxia_session=signing-session';
    const get = (path, headers = {}) => fetch(`${base}${path}`, { headers: { 'CF-Connecting-IP': ip, ...headers }, redirect: 'manual' });
    const form = (path, fields) => fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': ip },
      body: new URLSearchParams(fields).toString(),
    });
    const issueToken = async () => {
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
      const params = new URLSearchParams({
        client_id: 'signing-client',
        redirect_uri: 'https://client.example/callback',
        response_type: 'code',
        scope: 'openid',
        code_challenge: challenge,
        code_challenge_method: 'S256',
      });
      const consent = await get(`/oauth/authorize?${params}`, { cookie });
      if (consent.status !== 200) assert.fail(`consent failed: ${consent.status} ${await consent.text()}`);
      const requestId = (await consent.text()).match(/name="request_id" value="([^"]+)"/)?.[1];
      assert.ok(requestId);
      const approved = await fetch(`${base}/oauth/authorize`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': ip, cookie },
        body: new URLSearchParams({ request_id: requestId, decision: 'approve' }).toString(),
        redirect: 'manual',
      });
      if (approved.status !== 302) assert.fail(`approval failed: ${approved.status} ${await approved.text()}`);
      const code = new URL(approved.headers.get('location')).searchParams.get('code');
      assert.ok(code);
      const response = await form('/oauth/token', {
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://client.example/callback',
        client_id: 'signing-client',
        client_secret: clientSecret,
        code_verifier: verifier,
      });
      if (response.status !== 200) assert.fail(`token failed: ${response.status} ${await response.text()}`);
      return response.json();
    };
    return { get, issueToken };
  };

  const verifyIdToken = async (idToken, expectedKid, jwks) => {
    const [header, payload, signature] = idToken.split('.');
    assert.equal(JSON.parse(Buffer.from(header, 'base64url').toString()).kid, expectedKid);
    assert.equal(JSON.parse(Buffer.from(payload, 'base64url').toString()).sub, 'signing-user');
    const published = jwks.keys.find(key => key.kid === expectedKid);
    assert.ok(published, `JWKS must publish ${expectedKid}`);
    assert.equal(published.use, 'sig');
    assert.equal(published.alg, 'RS256');
    for (const field of PRIVATE_JWK_FIELDS) assert.equal(published[field], undefined, `JWKS leaked ${field}`);
    const verifyKey = await crypto.subtle.importKey('jwk', { ...published, key_ops: ['verify'] }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    assert.equal(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', verifyKey, Buffer.from(signature, 'base64url'), new TextEncoder().encode(`${header}.${payload}`)), true);
  };

  const secretLog = { value: '' };
  const secretWorker = await startWorker('flaxia-auth-signing-test', configPath, secretLog);
  const { get, issueToken } = makeClient(secretWorker.base);

  // The active key signs, both keys are published, and D1 holds public JWKs
  // only (private_jwk is an empty string because the column stays NOT NULL).
  const tokens = await issueToken();
  const jwks = await (await get('/oauth/jwks')).json();
  assert.equal(jwks.keys.length, 2);
  await verifyIdToken(tokens.id_token, activeKey.kid, jwks);
  const rows = query("SELECT kid, private_jwk FROM oauth_signing_keys ORDER BY created_at DESC");
  assert.deepEqual(rows.map(row => row.kid).sort(), [oldKey.kid, activeKey.kid].sort());
  for (const row of rows) assert.equal(row.private_jwk, '', 'D1 must not hold the private JWK in secret mode');
  assert.equal(secretLog.value.includes('OIDC_SIGNING_KEYS is not set'), false);

  // Rotation: revoking the active kid switches signing to the remaining key
  // and removes it from JWKS. Previously issued tokens still verify.
  query(`UPDATE oauth_signing_keys SET revoked_at = '2026-01-01T00:00:00.000Z' WHERE kid = '${activeKey.kid}'`);
  const rotatedTokens = await issueToken();
  const jwksAfterRevoke = await (await get('/oauth/jwks')).json();
  assert.deepEqual(jwksAfterRevoke.keys.map(key => key.kid), [oldKey.kid]);
  await verifyIdToken(rotatedTokens.id_token, oldKey.kid, jwksAfterRevoke);
  await verifyIdToken(tokens.id_token, activeKey.kid, { keys: [{ ...activeKey.publicOnly, kid: activeKey.kid, use: 'sig', alg: 'RS256' }] });

  // Fallback: without the secret the original D1 path issues a verifiable
  // token and logs a warning. The old public keys remain in JWKS for verify.
  await secretWorker.stop();
  const fallbackLog = { value: '' };
  const fallbackWorker = await startWorker('flaxia-auth-fallback-test', null, fallbackLog);
  const fallback = makeClient(fallbackWorker.base);
  const fallbackTokens = await fallback.issueToken();
  const fallbackJwks = await (await fallback.get('/oauth/jwks')).json();
  const fallbackKid = JSON.parse(Buffer.from(fallbackTokens.id_token.split('.')[0], 'base64url').toString()).kid;
  assert.notEqual(fallbackKid, oldKey.kid);
  await verifyIdToken(fallbackTokens.id_token, fallbackKid, fallbackJwks);
  assert.ok(query("SELECT private_jwk FROM oauth_signing_keys WHERE private_jwk <> ''").length > 0, 'fallback stores the private JWK in D1');
  assert.match(fallbackLog.value, /OIDC_SIGNING_KEYS is not set/);
});

test('a malformed OIDC signing key secret fails closed (no silent D1 fallback)', async () => {
  const { parseSigningKeySecret } = await import('../src/oauth/signing.ts');
  await assert.rejects(parseSigningKeySecret('not json'), /not valid JSON/);
  await assert.rejects(parseSigningKeySecret('{}'), /no signing key/);
  await assert.rejects(parseSigningKeySecret('[]'), /must be a JSON object/);
  await assert.rejects(
    parseSigningKeySecret(JSON.stringify({ keys: { kid: { kty: 'RSA', n: 'x', e: 'AQAB' } } })),
    /private JWK/,
  );
});

test('the signing secret accepts a bare kid -> private JWK map', async () => {
  const { parseSigningKeySecret } = await import('../src/oauth/signing.ts');
  const key = await newSigningKey();
  const parsed = await parseSigningKeySecret(JSON.stringify({ [key.kid]: key.privateJwk }));
  assert.equal(parsed.activeKid, null);
  assert.equal(parsed.keys.length, 1);
  assert.equal(parsed.keys[0].kid, key.kid);
});
