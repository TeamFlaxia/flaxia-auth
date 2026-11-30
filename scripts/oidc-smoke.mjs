/* flaxia-auth OIDC smoke check — Node 22+, no dependencies.
 * Ported from the one-off check used to verify the signing-key rollout. */
const BASE = (process.env.OIDC_BASE || 'https://auth.flaxia.app').replace(/\/$/, '');
const EXPECTED_KID = process.env.EXPECTED_KID || '';
const ID_TOKEN = process.env.ID_TOKEN || '';
const EXPECTED_AUD = process.env.EXPECTED_AUD || '';
const PRIVATE_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

// Browser-like User-Agent from the original one-off probe. A public probe
// from a CI runner was blocked by Cloudflare Bot Management regardless of
// User-Agent (commit 4d8e792), so this is a local/manual tool, not a CI job.
const USER_AGENT = 'Mozilla/5.0 (compatible; flaxia-oidc-smoke/1.0)';
const HEADERS = { 'user-agent': USER_AGENT, accept: 'application/json' };

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

function decodeJson(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

// Diagnostics for edge-side blocks (e.g. Cloudflare 403): the response body
// is consumed here, so only call this on a path that is already failing.
function describeResponse(response, body) {
  const headers = response.headers;
  const snippet = (body ?? '').slice(0, 200).replace(/\s+/g, ' ');
  return `cf-ray=${headers.get('cf-ray') ?? '-'} cf-mitigated=${headers.get('cf-mitigated') ?? '-'} server=${headers.get('server') ?? '-'} body="${snippet}"`;
}

async function getJson(url, label) {
  let response;
  try {
    response = await fetch(url, { headers: HEADERS });
  } catch (error) {
    fail(`${label} request failed: ${error?.message ?? error}`);
  }
  if (!response.ok) {
    const body = await response.text().catch(() => '');
    fail(`${label} HTTP ${response.status} (${describeResponse(response, body)})`);
  }
  let body = '';
  try {
    body = await response.text();
    return JSON.parse(body);
  } catch (error) {
    fail(`${label} returned invalid JSON: ${error?.message ?? error} (${describeResponse(response, body)})`);
  }
}

(async () => {
  const discovery = await getJson(`${BASE}/.well-known/openid-configuration`, 'discovery');
  console.log('issuer:', discovery.issuer);
  console.log('jwks_uri:', discovery.jwks_uri);
  if (discovery.jwks_uri !== `${BASE}/oauth/jwks`) {
    fail(`unexpected jwks_uri: ${discovery.jwks_uri}`);
  }

  const jwks = await getJson(discovery.jwks_uri, 'jwks');
  const keys = Array.isArray(jwks.keys) ? jwks.keys : [];
  if (keys.length === 0) {
    fail('JWKS has no keys');
  }
  for (const key of keys) {
    const leaked = PRIVATE_FIELDS.filter((field) => Object.prototype.hasOwnProperty.call(key, field));
    if (leaked.length > 0) {
      fail(`JWKS key ${key.kid} leaks private fields: ${leaked.join(',')}`);
    }
  }
  console.log('JWKS kids:', keys.map((key) => key.kid).join(', '));
  if (EXPECTED_KID && !keys.some((key) => key.kid === EXPECTED_KID)) {
    fail(`expected kid ${EXPECTED_KID} not in JWKS`);
  }

  if (ID_TOKEN) {
    const parts = ID_TOKEN.split('.');
    if (parts.length !== 3) {
      fail('ID_TOKEN is not a compact JWT');
    }
    const header = decodeJson(parts[0]);
    const payload = decodeJson(parts[1]);
    const key = keys.find((candidate) => candidate.kid === header.kid);
    if (!key) {
      fail(`token kid ${header.kid} not found in JWKS`);
    }
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      key,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      cryptoKey,
      Buffer.from(parts[2], 'base64url'),
      Buffer.from(`${parts[0]}.${parts[1]}`),
    );
    if (!valid) {
      fail('ID token signature is invalid');
    }
    if (discovery.issuer && payload.iss !== discovery.issuer) {
      fail(`iss mismatch: ${payload.iss}`);
    }
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (EXPECTED_AUD && !audience.includes(EXPECTED_AUD)) {
      fail(`aud mismatch: ${audience.join(',')}`);
    }
    console.log('ID token verified:', { kid: header.kid, sub: payload.sub, iss: payload.iss, aud: payload.aud, exp: payload.exp });
  } else {
    console.log('ID_TOKEN not set; signature verification skipped');
  }

  console.log('OK');
})().catch((error) => {
  fail(`unexpected error: ${error?.message ?? error}`);
});
