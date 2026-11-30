import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { resolve } from 'node:path';

const script = resolve('scripts/oidc-smoke.mjs');
const encoder = new TextEncoder();
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const ENV_KEYS = ['OIDC_BASE', 'EXPECTED_KID', 'ID_TOKEN', 'EXPECTED_AUD'];

// Each test owns an ephemeral port, so the suite is safe under parallel run.
// makeHandler receives the final base URL, which is only known after listen().
async function startServer(t, makeHandler) {
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await new Promise((done, fail) => server.once('error', fail).listen(0, '127.0.0.1', done));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(done => server.close(done));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  handler = makeHandler(base);
  return base;
}

// Async spawn: the child fetches this process's local server, so the parent
// event loop must stay free to answer those requests.
function runSmoke(base, extra = {}) {
  const env = { ...process.env };
  for (const key of ENV_KEYS) delete env[key];
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [script], { env: { ...env, OIDC_BASE: base, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', fail);
    child.on('close', status => done({ status, stdout, stderr }));
  });
}

async function newKey(kid = 'smoke-key') {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return {
    kid,
    publicJwk: { kty: 'RSA', n: publicJwk.n, e: publicJwk.e, kid, alg: 'RS256', use: 'sig' },
    privateJwk,
    privateKey: pair.privateKey,
  };
}

async function signJwt(key, payload, { corrupt = false } = {}) {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: key.kid }));
  const body = b64url(JSON.stringify(payload));
  const signature = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.privateKey, encoder.encode(`${header}.${body}`)));
  if (corrupt) signature[0] ^= 0xff;
  return `${header}.${body}.${b64url(signature)}`;
}

function oidcHandler(base, jwks, { discoveryStatus = 200, userAgents = null } = {}) {
  return (req, res) => {
    if (userAgents) userAgents.push(req.headers['user-agent']);
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') {
      if (discoveryStatus !== 200) {
        res.statusCode = discoveryStatus;
        res.end(JSON.stringify({ error: 'discovery unavailable' }));
        return;
      }
      res.end(JSON.stringify({ issuer: base, jwks_uri: `${base}/oauth/jwks` }));
      return;
    }
    if (req.url === '/oauth/jwks') {
      res.end(JSON.stringify(jwks));
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  };
}

test('oidc-smoke verifies discovery, JWKS and a signed ID token', async t => {
  const key = await newKey();
  const userAgents = [];
  const base = await startServer(t, base => oidcHandler(base, { keys: [key.publicJwk] }, { userAgents }));
  const token = await signJwt(key, { iss: base, aud: 'flaxia-test-client', sub: 'smoke-user', exp: 4102444800 });
  const result = await runSmoke(base, { EXPECTED_KID: key.kid, EXPECTED_AUD: 'flaxia-test-client', ID_TOKEN: token });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /\bOK\b/);
  assert.equal(result.stderr, '');
  assert.equal(userAgents.length, 2);
  for (const ua of userAgents) {
    assert.equal(ua, 'Mozilla/5.0 (compatible; flaxia-oidc-smoke/1.0)');
  }
});

test('oidc-smoke fails when EXPECTED_KID is absent from JWKS', async t => {
  const key = await newKey();
  const base = await startServer(t, base => oidcHandler(base, { keys: [key.publicJwk] }));
  const result = await runSmoke(base, { EXPECTED_KID: 'some-other-kid' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL: expected kid some-other-kid not in JWKS/);
});

test('oidc-smoke fails when the JWKS leaks a private field', async t => {
  const key = await newKey();
  const jwks = { keys: [{ ...key.publicJwk, d: key.privateJwk.d }] };
  const base = await startServer(t, base => oidcHandler(base, jwks));
  const result = await runSmoke(base, { EXPECTED_KID: key.kid });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL: JWKS key smoke-key leaks private fields: d/);
});

test('oidc-smoke fails when the ID token signature is invalid', async t => {
  const key = await newKey();
  const base = await startServer(t, base => oidcHandler(base, { keys: [key.publicJwk] }));
  const token = await signJwt(key, { iss: base, aud: 'flaxia-test-client', sub: 'smoke-user', exp: 4102444800 }, { corrupt: true });
  const result = await runSmoke(base, { EXPECTED_KID: key.kid, EXPECTED_AUD: 'flaxia-test-client', ID_TOKEN: token });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL: ID token signature is invalid/);
});

test('oidc-smoke fails when discovery returns an error', async t => {
  const key = await newKey();
  const base = await startServer(t, base => oidcHandler(base, { keys: [key.publicJwk] }, { discoveryStatus: 500 }));
  const result = await runSmoke(base);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL: discovery HTTP 500/);
});

test('oidc-smoke logs edge diagnostics when a request is blocked', async t => {
  const base = await startServer(t, () => (req, res) => {
    res.statusCode = 403;
    res.setHeader('cf-ray', 'abc123-NRT');
    res.setHeader('cf-mitigated', 'challenge');
    res.setHeader('server', 'cloudflare');
    res.setHeader('content-type', 'text/html');
    res.end('<html>Access denied by Cloudflare</html>');
  });
  const result = await runSmoke(base);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL: discovery HTTP 403/);
  assert.match(result.stderr, /cf-ray=abc123-NRT/);
  assert.match(result.stderr, /cf-mitigated=challenge/);
  assert.match(result.stderr, /server=cloudflare/);
  assert.match(result.stderr, /Access denied by Cloudflare/);
});

test('oidc-smoke skips signature verification when no ID_TOKEN is provided', async t => {
  const key = await newKey();
  const base = await startServer(t, base => oidcHandler(base, { keys: [key.publicJwk] }));
  const result = await runSmoke(base, { EXPECTED_KID: key.kid });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /ID_TOKEN not set; signature verification skipped/);
  assert.match(result.stdout, /\bOK\b/);
});
