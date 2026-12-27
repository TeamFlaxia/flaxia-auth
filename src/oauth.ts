// OAuth 2.0 / OpenID Connect provider.
//
// The authorization server is Flaxia Auth itself. Relying parties register
// through the trusted Flaxia service binding, then use the standard
// authorization-code + PKCE flow. ID tokens are RS256 JWTs. The signing key is
// read from the OIDC_SIGNING_KEYS Worker secret when configured; D1 keeps only
// kid + public JWK there. Environments without the secret fall back to the
// original D1-stored private JWK (with a warning) for backwards compatibility.
//
// Scope of this implementation:
//   - authorization_code (PKCE S256 required for every client)
//   - refresh_token with rotation and reuse detection
//   - ID token (iss/sub/aud/exp/iat/nonce)
//   - UserInfo, JWKS, discovery, revocation
// Client registration and signing-key rotation are handled by the trusted
// service-binding routes registered in createOAuthBridgeApp.
import type { Context } from 'hono';
import { Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import { bodyLimit } from 'hono/body-limit';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import type { User } from './session.ts';
import { cookieName, sessionUser } from './session.ts';
import { constantTimeEqual, expiry, random, rateLimit, sha256url, trustedRequestIp } from './util.ts';
import { corsAnyOrigin, corsRegisteredOrigins } from './oauth/cors.ts';
import { detectConsentLanguage, renderConsentPage } from './oauth/consent.ts';
import { InvalidClaimsError, parseAllowedClaims, userInfoClaimsFor } from './oauth/claims.ts';
import { publishedSigningKeys, signingKey } from './oauth/signing.ts';

const ISSUER = 'https://auth.flaxia.app';
const ACCESS_TOKEN_TTL_SECONDS = 3600;
const REFRESH_TOKEN_TTL_SECONDS = 30 * 86400;
const CODE_TTL_SECONDS = 60;
const KNOWN_SCOPES = ['openid', 'profile', 'email', 'offline_access'];
const SUPPORTED_GRANT_TYPES = ['authorization_code', 'refresh_token'];

type OAuthClient = {
  client_id: string;
  client_secret_hash: string | null;
  client_name: string;
  redirect_uris: string;
  allowed_scopes: string;
  allowed_claims: string;
  is_confidential: number;
  pkce_required: number;
  grant_types: string;
  created_at: string;
  revoked_at: string | null;
};

type OAuthCode = {
  code_hash: string;
  client_id: string;
  user_id: string;
  session_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: string;
  scope: string;
  state: string | null;
  nonce: string | null;
  expires_at: string;
  consumed_at: string | null;
};

type OAuthRefreshToken = {
  token_hash: string;
  client_id: string;
  user_id: string;
  session_id: string;
  scope: string;
  expires_at: string;
  revoked_at: string | null;
};

type IssuedTokens = {
  access_token: string;
  token_type: 'Bearer';
  refresh_token?: string;
  id_token?: string;
  expires_in: number;
  scope: string;
};

function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function parseJsonStringArray(value: string): string[] {
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === 'string') : [];
  } catch { return []; }
}

function basicAuth(c: { req: { header(name: string): string | undefined } }): { clientId: string; secret: string } | null {
  const header = c.req.header('Authorization');
  if (!header || !header.startsWith('Basic ')) return null;
  try {
    const decoded = atob(header.slice('Basic '.length));
    const separator = decoded.indexOf(':');
    if (separator < 0) return null;
    // RFC 6749: the credentials are application/x-www-form-urlencoded.
    const decode = (value: string) => decodeURIComponent(value.replace(/\+/g, ' '));
    return { clientId: decode(decoded.slice(0, separator)), secret: decode(decoded.slice(separator + 1)) };
  } catch { return null; }
}

async function clientFor(db: D1Database, clientId: string): Promise<OAuthClient | null> {
  if (!clientId || clientId.length > 128) return null;
  return db.prepare('SELECT * FROM oauth_clients WHERE client_id = ? AND revoked_at IS NULL').bind(clientId).first<OAuthClient>();
}

async function authenticateClient(db: D1Database, clientId: string, clientSecret: string): Promise<OAuthClient | null> {
  const client = await clientFor(db, clientId);
  if (!client) return null;
  if (client.is_confidential) {
    if (!clientSecret || !client.client_secret_hash) return null;
    return constantTimeEqual(await sha256url(clientSecret), client.client_secret_hash) ? client : null;
  }
  // Public clients authenticate with their client_id only; PKCE is mandatory.
  return client;
}

// When a refresh token is rotated, the new tokens are persisted in the same
// batch as the revocation. The guard makes the INSERTs conditional on that
// revocation having taken effect, so a losing concurrent rotation cannot leave
// a usable token behind even if a family revocation lands in between.
type RotationClaim = { tokenHash: string; revokedAt: string };

async function prepareTokens(env: Env, db: D1Database, client: OAuthClient, user: User, sessionId: string, scope: string, nonce: string | null, withRefresh: boolean, rotation?: RotationClaim): Promise<{ tokens: IssuedTokens; statements: D1PreparedStatement[] }> {
  const scopes = scope.split(' ').filter(Boolean);
  // Sign before persisting anything: a signing failure must not leave
  // unusable tokens behind.
  let idToken: string | null = null;
  if (scopes.includes('openid')) {
    const { kid, key } = await signingKey(env, db);
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: 'RS256', typ: 'JWT', kid };
    const payload: Record<string, unknown> = { iss: ISSUER, sub: user.id, aud: client.client_id, iat: now, exp: now + ACCESS_TOKEN_TTL_SECONDS };
    if (nonce) payload.nonce = nonce;
    const encoded = `${b64url(new TextEncoder().encode(JSON.stringify(header)))}.${b64url(new TextEncoder().encode(JSON.stringify(payload)))}`;
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(encoded));
    idToken = `${encoded}.${b64url(new Uint8Array(signature))}`;
  }

  const accessToken = random();
  const accessHash = await sha256url(accessToken);
  let refreshToken: string | null = null;
  let refreshHash: string | null = null;
  if (withRefresh) {
    refreshToken = random();
    refreshHash = await sha256url(refreshToken);
  }
  const guard = rotation
    ? ' WHERE EXISTS (SELECT 1 FROM oauth_refresh_tokens WHERE token_hash = ? AND revoked_at = ?)'
    : '';
  const guardBinds = rotation ? [rotation.tokenHash, rotation.revokedAt] : [];
  const accessColumns = 'token_hash, client_id, user_id, session_id, scope, refresh_token_hash, expires_at';
  const accessValues = [accessHash, client.client_id, user.id, sessionId, scope, refreshHash, expiry(ACCESS_TOKEN_TTL_SECONDS * 1000)];
  const statements = [
    rotation
      ? db.prepare(`INSERT INTO oauth_access_tokens (${accessColumns}) SELECT ?, ?, ?, ?, ?, ?, ?${guard}`).bind(...accessValues, ...guardBinds)
      : db.prepare(`INSERT INTO oauth_access_tokens (${accessColumns}) VALUES (?, ?, ?, ?, ?, ?, ?)`).bind(...accessValues),
  ];
  if (refreshHash) {
    const refreshValues = [refreshHash, client.client_id, user.id, sessionId, scope, expiry(REFRESH_TOKEN_TTL_SECONDS * 1000)];
    statements.push(
      rotation
        ? db.prepare(`INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, session_id, scope, expires_at) SELECT ?, ?, ?, ?, ?, ?${guard}`).bind(...refreshValues, ...guardBinds)
        : db.prepare('INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, session_id, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?)').bind(...refreshValues),
    );
  }
  return {
    tokens: {
      access_token: accessToken,
      token_type: 'Bearer',
      ...(refreshToken ? { refresh_token: refreshToken } : {}),
      ...(idToken ? { id_token: idToken } : {}),
      expires_in: ACCESS_TOKEN_TTL_SECONDS,
      scope,
    },
    statements,
  };
}

async function issueTokens(env: Env, db: D1Database, client: OAuthClient, user: User, sessionId: string, scope: string, nonce: string | null, withRefresh: boolean): Promise<IssuedTokens> {
  const { tokens, statements } = await prepareTokens(env, db, client, user, sessionId, scope, nonce, withRefresh);
  await db.batch(statements);
  return tokens;
}

async function revokeFamily(db: D1Database, clientId: string, userId: string, sessionId: string): Promise<void> {
  const now = new Date().toISOString();
  await db.batch([
    db.prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE client_id = ? AND user_id = ? AND session_id = ? AND revoked_at IS NULL').bind(now, clientId, userId, sessionId),
    db.prepare('UPDATE oauth_access_tokens SET revoked_at = ? WHERE client_id = ? AND user_id = ? AND session_id = ? AND revoked_at IS NULL').bind(now, clientId, userId, sessionId),
  ]);
}

type OAuthContext = Context<{ Bindings: Env }>;

function jsonError(c: OAuthContext, status: ContentfulStatusCode, error: string, description?: string): Response {
  c.header('Cache-Control', 'no-store');
  return c.json({ error, ...(description ? { error_description: description } : {}) }, status);
}

/**
 * Refuse an OAuth request that has no trusted client IP instead of collapsing
 * every such caller into one shared rate-limit bucket.
 */
async function ipRateLimit(c: OAuthContext, bucket: string, limit: number): Promise<Response | null> {
  const ip = trustedRequestIp(c);
  if (!ip) return jsonError(c, 503, 'ip_unavailable', 'client IP is required');
  if (await rateLimit(c.env.DB, `${bucket}:ip:${ip}`, limit)) {
    return jsonError(c, 429, 'rate_limited', 'too many requests');
  }
  return null;
}

export function createOAuthApp(): Hono<{ Bindings: Env }> {
  const oauth = new Hono<{ Bindings: Env }>();
  oauth.use('/.well-known/*', corsAnyOrigin);
  oauth.use('/oauth/jwks', corsAnyOrigin);
  oauth.use('/oauth/token', corsRegisteredOrigins);
  oauth.use('/oauth/userinfo', corsRegisteredOrigins);
  oauth.use('/oauth/revoke', corsRegisteredOrigins);
  oauth.use('/oauth/token', bodyLimit({ maxSize: 4096, onError: c => c.json({ error: 'Request too large' }, 413) }));
  oauth.use('/oauth/revoke', bodyLimit({ maxSize: 2048, onError: c => c.json({ error: 'Request too large' }, 413) }));
  oauth.use('/oauth/authorize', bodyLimit({ maxSize: 16 * 1024, onError: c => c.json({ error: 'Request too large' }, 413) }));
  oauth.use('/oauth/userinfo', bodyLimit({ maxSize: 4096, onError: c => c.json({ error: 'Request too large' }, 413) }));

  const discovery = {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/oauth/authorize`,
    token_endpoint: `${ISSUER}/oauth/token`,
    userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
    jwks_uri: `${ISSUER}/oauth/jwks`,
    revocation_endpoint: `${ISSUER}/oauth/revoke`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: SUPPORTED_GRANT_TYPES,
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: KNOWN_SCOPES,
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    id_token_encryption_alg_values_supported: [],
    userinfo_signing_alg_values_supported: [],
    // Global metadata: the claims this OP can issue in principle. The subset
    // actually disclosed to a relying party is per-client and is returned by
    // the registration/update endpoints as `claims_supported` (the ID token
    // itself stays minimal: iss/sub/aud/iat/exp/nonce).
    claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'preferred_username', 'name', 'email', 'email_verified'],
    // We do not honour per-request `claims`; the client allowlist is the only
    // configurable upper bound on UserInfo disclosures.
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    require_request_uri_registration: false,
    display_values_supported: ['page'],
  };
  const discoveryHandler = (c: OAuthContext) => {
    c.header('Cache-Control', 'public, max-age=3600');
    return c.json(discovery);
  };
  oauth.get('/.well-known/openid-configuration', discoveryHandler);
  oauth.get('/.well-known/oauth-authorization-server', discoveryHandler);

  oauth.get('/oauth/jwks', async c => {
    // Public keys only: D1 rows are stripped of private JWK fields and the
    // secret's public halves are derived from the private JWK, never copied.
    const keys = await publishedSigningKeys(c.env, c.env.DB);
    c.header('Cache-Control', 'public, max-age=3600');
    return c.json({ keys: keys.map(row => ({ ...row.jwk, use: 'sig', alg: 'RS256', kid: row.kid })) });
  });

  oauth.get('/oauth/authorize', async c => {
    const query = new URL(c.req.url).searchParams;
    const clientId = query.get('client_id') ?? '';
    const requestedUri = query.get('redirect_uri') ?? '';
    const responseType = query.get('response_type') ?? '';
    const scopeParam = query.get('scope') ?? '';
    const state = query.get('state') ?? '';
    const nonce = query.get('nonce') ?? '';
    const challenge = query.get('code_challenge') ?? '';
    const challengeMethod = query.get('code_challenge_method') ?? '';
    const prompt = query.get('prompt') ?? '';

    const invalid = (error: string, description: string) => jsonError(c, 400, error, description);
    const redirectError = (uri: string, error: string, description: string) => {
      const target = new URL(uri);
      target.searchParams.set('error', error);
      target.searchParams.set('error_description', description);
      if (state) target.searchParams.set('state', state);
      return c.redirect(target.toString(), 302);
    };

    if (!clientId) return invalid('invalid_request', 'client_id is required');
    const client = await clientFor(c.env.DB, clientId);
    if (!client) return invalid('invalid_client', 'unknown client_id');
    const registeredUris = parseJsonStringArray(client.redirect_uris);
    let redirectUri: string;
    if (!requestedUri) {
      if (registeredUris.length !== 1) return invalid('invalid_request', 'redirect_uri is required');
      redirectUri = registeredUris[0];
    } else {
      // Exact match only: never redirect to an unregistered URI.
      if (!registeredUris.includes(requestedUri)) return invalid('invalid_request', 'redirect_uri is not registered');
      redirectUri = requestedUri;
    }
    if (responseType !== 'code') return redirectError(redirectUri, 'unsupported_response_type', 'only code is supported');
    if (!parseJsonStringArray(client.grant_types).includes('authorization_code')) return redirectError(redirectUri, 'unauthorized_client', 'authorization_code grant is not allowed for this client');
    const scopes = scopeParam.split(' ').filter(Boolean);
    const allowedScopes = parseJsonStringArray(client.allowed_scopes);
    if (!scopes.includes('openid')) return redirectError(redirectUri, 'invalid_scope', 'openid scope is required');
    if (scopes.some(scope => !KNOWN_SCOPES.includes(scope))) return redirectError(redirectUri, 'invalid_scope', 'unsupported scope');
    if (scopes.some(scope => !allowedScopes.includes(scope))) return redirectError(redirectUri, 'invalid_scope', 'scope not allowed for this client');
    if (!challenge) return redirectError(redirectUri, 'invalid_request', 'code_challenge is required');
    if (challengeMethod !== 'S256') return redirectError(redirectUri, 'invalid_request', 'code_challenge_method must be S256');
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) return redirectError(redirectUri, 'invalid_request', 'invalid code_challenge');
    if (state.length > 1024) return redirectError(redirectUri, 'invalid_request', 'state is too long');
    if (nonce.length > 1024) return redirectError(redirectUri, 'invalid_request', 'nonce is too long');

    const authorizeLimited = await ipRateLimit(c, 'oauth-authorize', 60);
    if (authorizeLimited) return authorizeLimited;

    const sessionToken = getCookie(c, cookieName);
    const user = await sessionUser(c.env.DB, sessionToken);
    if (!user || !sessionToken) return redirectError(redirectUri, 'login_required', 'authentication required');

    // Consent is required for every authorization. `prompt=none` cannot show
    // the page, so a logged-in user has to be told that interaction is needed.
    if (prompt.split(/\s+/).includes('none')) {
      return redirectError(redirectUri, 'interaction_required', 'user consent is required');
    }

    const now = new Date().toISOString();
    await c.env.DB.prepare('DELETE FROM oauth_authorization_requests WHERE expires_at <= ?').bind(now).run();
    await c.env.DB.prepare('DELETE FROM oauth_authorization_codes WHERE expires_at <= ?').bind(now).run();

    const requestId = random();
    await c.env.DB.prepare(`INSERT INTO oauth_authorization_requests
      (id, user_id, session_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'S256', ?, ?)`)
      .bind(
        requestId,
        user.id,
        sessionToken,
        client.client_id,
        redirectUri,
        scopes.join(' '),
        state || null,
        nonce || null,
        challenge,
        now,
        expiry(10 * 60 * 1000),
      ).run();

    const language = detectConsentLanguage(query.get('lang'), c.req.header('Accept-Language'));
    // The consent page lists the UserInfo claims this client will actually
    // receive, not just the scope names.
    const disclosedClaims = Object.keys(userInfoClaimsFor(user, scopes, client.allowed_claims));
    c.header('Cache-Control', 'no-store');
    c.header('X-Frame-Options', 'DENY');
    c.header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    c.header('Referrer-Policy', 'no-referrer');
    return c.html(renderConsentPage({
      language,
      clientName: client.client_name || client.client_id,
      clientId: client.client_id,
      redirectUri,
      scopes,
      claims: disclosedClaims,
      username: user.username,
      displayName: user.display_name,
      requestId,
      theme: query.get('theme'),
    }));
  });

  oauth.post('/oauth/authorize', async c => {
    const contentType = c.req.header('Content-Type') ?? '';
    if (!contentType.toLowerCase().includes('application/x-www-form-urlencoded')) {
      return jsonError(c, 400, 'invalid_request', 'expected application/x-www-form-urlencoded');
    }

    // A consent form is same-origin. Reject a cross-site POST even if a
    // browser omits SameSite protection, and keep the request id unguessable.
    const origin = c.req.header('Origin');
    if (origin && origin !== new URL(c.req.url).origin) {
      return jsonError(c, 403, 'invalid_request', 'cross-origin consent is not allowed');
    }
    const site = c.req.header('Sec-Fetch-Site');
    if (site && site !== 'same-origin' && site !== 'none') {
      return jsonError(c, 403, 'invalid_request', 'cross-origin consent is not allowed');
    }

    let form: URLSearchParams;
    try { form = new URLSearchParams(await c.req.text()); } catch {
      return jsonError(c, 400, 'invalid_request', 'invalid body');
    }
    const requestId = form.get('request_id') ?? '';
    const decision = form.get('decision') ?? '';
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(requestId) || (decision !== 'approve' && decision !== 'deny')) {
      return jsonError(c, 400, 'invalid_request', 'invalid consent request');
    }

    const sessionToken = getCookie(c, cookieName);
    const user = await sessionUser(c.env.DB, sessionToken);
    if (!user || !sessionToken) return jsonError(c, 401, 'login_required', 'authentication required');
    if (await rateLimit(c.env.DB, `oauth-consent:user:${user.id}`, 60)) {
      return jsonError(c, 429, 'rate_limited', 'too many requests');
    }

    const row = await c.env.DB.prepare(`SELECT id, user_id, session_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at, consumed_at
      FROM oauth_authorization_requests WHERE id = ? LIMIT 1`)
      .bind(requestId)
      .first<{
        id: string;
        user_id: string;
        session_id: string;
        client_id: string;
        redirect_uri: string;
        scope: string;
        state: string | null;
        nonce: string | null;
        code_challenge: string;
        code_challenge_method: string;
        expires_at: string;
        consumed_at: string | null;
      }>();
    const now = new Date().toISOString();
    if (!row || row.user_id !== user.id || row.session_id !== sessionToken ||
        row.consumed_at !== null || row.expires_at <= now) {
      return jsonError(c, 400, 'invalid_request', 'authorization request is invalid or expired');
    }

    const redirectWithError = (error: string, description: string): Response => {
      const target = new URL(row.redirect_uri);
      target.searchParams.set('error', error);
      target.searchParams.set('error_description', description);
      if (row.state) target.searchParams.set('state', row.state);
      c.header('Cache-Control', 'no-store');
      return c.redirect(target.toString(), 302);
    };

    const consumed = await c.env.DB.prepare(
      `UPDATE oauth_authorization_requests SET consumed_at = ?
       WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
    ).bind(now, row.id, now).run();
    if (consumed.meta.changes !== 1) {
      return jsonError(c, 400, 'invalid_request', 'authorization request is invalid or expired');
    }

    if (decision === 'deny') return redirectWithError('access_denied', 'the user denied the request');

    const client = await clientFor(c.env.DB, row.client_id);
    if (!client) return redirectWithError('invalid_client', 'the client is no longer available');
    const scopes = row.scope.split(' ').filter(Boolean);
    const allowed = parseJsonStringArray(client.allowed_scopes);
    if (!scopes.includes('openid') || scopes.some(scope => !KNOWN_SCOPES.includes(scope) || !allowed.includes(scope))) {
      return redirectWithError('invalid_scope', 'the requested scope is no longer allowed');
    }

    const code = random();
    try {
      await c.env.DB.prepare(`INSERT INTO oauth_authorization_codes
        (code_hash, client_id, user_id, session_id, redirect_uri, code_challenge, code_challenge_method, scope, state, nonce, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?)`)
        .bind(
          await sha256url(code),
          client.client_id,
          user.id,
          sessionToken,
          row.redirect_uri,
          row.code_challenge,
          row.scope,
          row.state,
          row.nonce,
          expiry(CODE_TTL_SECONDS * 1000),
        ).run();
    } catch {
      // The request was not completed after all; allow the browser to retry.
      await c.env.DB.prepare('UPDATE oauth_authorization_requests SET consumed_at = NULL WHERE id = ? AND consumed_at = ?')
        .bind(row.id, now).run();
      return jsonError(c, 500, 'server_error', 'could not create the authorization code');
    }

    const target = new URL(row.redirect_uri);
    target.searchParams.set('code', code);
    if (row.state) target.searchParams.set('state', row.state);
    c.header('Cache-Control', 'no-store');
    return c.redirect(target.toString(), 302);
  });

  oauth.post('/oauth/token', async c => {
    const contentType = c.req.header('Content-Type') ?? '';
    if (!contentType.toLowerCase().includes('application/x-www-form-urlencoded')) return jsonError(c, 400, 'invalid_request', 'expected application/x-www-form-urlencoded');
    let form: URLSearchParams;
    try { form = new URLSearchParams(await c.req.text()); } catch { return jsonError(c, 400, 'invalid_request', 'invalid body'); }
    const grantType = form.get('grant_type') ?? '';
    const basic = basicAuth(c);
    const clientId = form.get('client_id') ?? basic?.clientId ?? '';
    const clientSecret = form.get('client_secret') ?? basic?.secret ?? '';

    const tokenLimited = await ipRateLimit(c, 'oauth-token', 60);
    if (tokenLimited) return tokenLimited;
    const client = await authenticateClient(c.env.DB, clientId, clientSecret);
    if (!client) return jsonError(c, 401, 'invalid_client', 'client authentication failed');
    if (await rateLimit(c.env.DB, `oauth-token:client:${client.client_id}`, 120)) return jsonError(c, 429, 'rate_limited', 'too many requests');
    if (grantType !== 'authorization_code' && grantType !== 'refresh_token') return jsonError(c, 400, 'unsupported_grant_type', 'only authorization_code and refresh_token are supported');
    if (!parseJsonStringArray(client.grant_types).includes(grantType)) return jsonError(c, 400, 'unauthorized_client', 'grant type is not allowed for this client');

    const invalidGrant = () => jsonError(c, 400, 'invalid_grant', 'grant is invalid or expired');
    const now = new Date().toISOString();

    if (grantType === 'authorization_code') {
      const code = form.get('code') ?? '';
      const redirectUri = form.get('redirect_uri') ?? '';
      const verifier = form.get('code_verifier') ?? '';
      if (!code || !redirectUri || !verifier) return invalidGrant();
      const codeHash = await sha256url(code);
      const stored = await c.env.DB.prepare(`SELECT * FROM oauth_authorization_codes
        WHERE code_hash = ? AND client_id = ? AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?`)
        .bind(codeHash, client.client_id, redirectUri, now).first<OAuthCode>();
      if (!stored) return invalidGrant();
      // PKCE: compare the derived challenge, not the verifier.
      if (!constantTimeEqual(await sha256url(verifier), stored.code_challenge)) return invalidGrant();
      // Consume exactly once, even if two exchanges race.
      const consumed = await c.env.DB.prepare('UPDATE oauth_authorization_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL').bind(now, codeHash).run();
      if (consumed.meta.changes !== 1) return invalidGrant();
      const user = await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(stored.user_id).first<User>();
      const session = await c.env.DB.prepare('SELECT id FROM sessions WHERE id = ? AND user_id = ? AND expires_at > ?').bind(stored.session_id, stored.user_id, now).first<{ id: string }>();
      if (!user || user.frozen_at || !session) return invalidGrant();
      const tokens = await issueTokens(c.env, c.env.DB, client, user, session.id, stored.scope, stored.nonce, stored.scope.split(' ').includes('offline_access'));
      c.header('Cache-Control', 'no-store');
      c.header('Pragma', 'no-cache');
      return c.json(tokens);
    }

    if (grantType === 'refresh_token') {
      const token = form.get('refresh_token') ?? '';
      if (!token) return invalidGrant();
      const tokenHash = await sha256url(token);
      const stored = await c.env.DB.prepare('SELECT * FROM oauth_refresh_tokens WHERE token_hash = ? AND client_id = ?').bind(tokenHash, client.client_id).first<OAuthRefreshToken>();
      if (!stored || stored.expires_at <= now) return invalidGrant();
      if (stored.revoked_at) {
        // Refresh token reuse after rotation: revoke the whole family.
        await revokeFamily(c.env.DB, client.client_id, stored.user_id, stored.session_id);
        return invalidGrant();
      }
      const requested = (form.get('scope') ?? '').split(' ').filter(Boolean);
      if (requested.length) {
        const granted = stored.scope.split(' ');
        if (requested.some(scope => !granted.includes(scope))) return jsonError(c, 400, 'invalid_scope', 'requested scope exceeds granted scope');
      }
      const scope = requested.length ? requested.join(' ') : stored.scope;
      const user = await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(stored.user_id).first<User>();
      const session = await c.env.DB.prepare('SELECT id FROM sessions WHERE id = ? AND user_id = ? AND expires_at > ?').bind(stored.session_id, stored.user_id, now).first<{ id: string }>();
      if (!user || user.frozen_at || !session) return invalidGrant();
      // Rotate: the presented refresh token and its access tokens stop working.
      // The conditional UPDATE is the atomic claim: if a concurrent request
      // already rotated this token between our SELECT and here, it changes no
      // rows. Treat that as reuse and revoke the whole family, exactly like the
      // authorization-code single-use check above. New tokens are written in
      // the same batch, guarded on that claim, so no usable token can be
      // issued after a competing reuse detection revokes the family.
      const prepared = await prepareTokens(c.env, c.env.DB, client, user, session.id, scope, null, true, { tokenHash, revokedAt: now });
      const rotation = await c.env.DB.batch([
        c.env.DB.prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL').bind(now, tokenHash),
        c.env.DB.prepare('UPDATE oauth_access_tokens SET revoked_at = ? WHERE refresh_token_hash = ? AND revoked_at IS NULL').bind(now, tokenHash),
        ...prepared.statements,
      ]);
      if (rotation[0].meta.changes !== 1) {
        await revokeFamily(c.env.DB, client.client_id, stored.user_id, stored.session_id);
        return invalidGrant();
      }
      c.header('Cache-Control', 'no-store');
      c.header('Pragma', 'no-cache');
      return c.json(prepared.tokens);
    }

    return jsonError(c, 400, 'unsupported_grant_type', 'only authorization_code and refresh_token are supported');
  });

  const bearerToken = (c: OAuthContext): string | null => {
    const header = c.req.header('Authorization');
    if (!header || !header.startsWith('Bearer ')) return null;
    const token = header.slice('Bearer '.length).trim();
    return token || null;
  };

  const userinfo = async (c: OAuthContext, token: string | null): Promise<Response> => {
    const userinfoLimited = await ipRateLimit(c, 'oauth-userinfo', 120);
    if (userinfoLimited) return userinfoLimited;
    if (!token) {
      c.header('WWW-Authenticate', 'Bearer');
      return jsonError(c, 401, 'invalid_token', 'missing bearer token');
    }
    const now = new Date().toISOString();
    const row = await c.env.DB.prepare(`SELECT a.*, u.username, u.display_name, u.email
      FROM oauth_access_tokens a JOIN users u ON u.id = a.user_id
      WHERE a.token_hash = ? AND a.revoked_at IS NULL AND a.expires_at > ?`)
      .bind(await sha256url(token), now).first<OAuthRefreshToken & { username: string; display_name: string; email: string | null }>();
    if (!row || row.revoked_at) {
      c.header('WWW-Authenticate', 'Bearer error="invalid_token"');
      return jsonError(c, 401, 'invalid_token', 'token is invalid or expired');
    }
    const client = await clientFor(c.env.DB, row.client_id);
    if (!client) {
      c.header('WWW-Authenticate', 'Bearer error="invalid_token"');
      return jsonError(c, 401, 'invalid_token', 'token client is no longer available');
    }
    const scopes = row.scope.split(' ');
    if (!scopes.includes('openid')) return jsonError(c, 403, 'insufficient_scope', 'openid scope is required');
    const claims = userInfoClaimsFor(
      { id: row.user_id, username: row.username, display_name: row.display_name, email: row.email },
      scopes,
      client.allowed_claims,
    );
    c.header('Cache-Control', 'no-store');
    return c.json(claims);
  };

  oauth.get('/oauth/userinfo', async c => userinfo(c, bearerToken(c)));
  oauth.post('/oauth/userinfo', async c => {
    let body: URLSearchParams | null = null;
    try { body = new URLSearchParams(await c.req.text()); } catch { /* fall through to header */ }
    return userinfo(c, bearerToken(c) ?? body?.get('access_token') ?? null);
  });

  oauth.post('/oauth/revoke', async c => {
    const contentType = c.req.header('Content-Type') ?? '';
    if (!contentType.toLowerCase().includes('application/x-www-form-urlencoded')) return jsonError(c, 400, 'invalid_request', 'expected application/x-www-form-urlencoded');
    let form: URLSearchParams;
    try { form = new URLSearchParams(await c.req.text()); } catch { return jsonError(c, 400, 'invalid_request', 'invalid body'); }
    const revokeLimited = await ipRateLimit(c, 'oauth-revoke', 60);
    if (revokeLimited) return revokeLimited;
    const basic = basicAuth(c);
    const clientId = form.get('client_id') ?? basic?.clientId ?? '';
    const clientSecret = form.get('client_secret') ?? basic?.secret ?? '';
    const client = await authenticateClient(c.env.DB, clientId, clientSecret);
    if (!client) return jsonError(c, 401, 'invalid_client', 'client authentication failed');
    const token = form.get('token') ?? '';
    if (!token) return jsonError(c, 400, 'invalid_request', 'token is required');
    const tokenHash = await sha256url(token);
    const now = new Date().toISOString();
    const refresh = await c.env.DB.prepare('SELECT token_hash FROM oauth_refresh_tokens WHERE token_hash = ? AND client_id = ?').bind(tokenHash, client.client_id).first();
    if (refresh) {
      await c.env.DB.batch([
        c.env.DB.prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL').bind(now, tokenHash),
        c.env.DB.prepare('UPDATE oauth_access_tokens SET revoked_at = ? WHERE refresh_token_hash = ? AND revoked_at IS NULL').bind(now, tokenHash),
      ]);
      return c.json({});
    }
    await c.env.DB.prepare('UPDATE oauth_access_tokens SET revoked_at = ? WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL').bind(now, tokenHash, client.client_id).run();
    // RFC 7009: respond 200 even when the token is unknown.
    return c.json({});
  });

  return oauth;
}

// Redirect URIs must be absolute and fragment-free. HTTP is allowed only for
// loopback development so production clients cannot be tricked into accepting
// insecure redirects.
function isValidRedirectUri(uri: string): boolean {
  if (uri.length === 0 || uri.length > 2048 || uri.includes('#')) return false;
  let parsed: URL;
  try { parsed = new URL(uri); } catch { return false; }
  // Userinfo in a redirect URI is a phishing aid and never needed.
  if (parsed.username || parsed.password) return false;
  if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) return true;
  return parsed.protocol === 'https:' && parsed.hostname.length > 0;
}

// Trusted Flaxia service-binding administration for OAuth clients and signing
// keys. Only the Flaxia application can reach these routes.
export function createOAuthBridgeApp(): Hono<{ Bindings: Env }> {
  const admin = new Hono<{ Bindings: Env }>();

  admin.post('/api/flaxia/oauth/clients', bodyLimit({ maxSize: 2048 }), async c => {
    c.header('Cache-Control', 'no-store');
    let body: Record<string, unknown>;
    try { body = await c.req.json(); } catch { return c.json({ error: 'Invalid request' }, 400); }
    if (!body || typeof body !== 'object' || Array.isArray(body)) return c.json({ error: 'Invalid request' }, 400);
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 20 ||
        !redirectUris.every(uri => typeof uri === 'string' && isValidRedirectUri(uri))) return c.json({ error: 'Invalid redirect URI' }, 400);
    const clientId = typeof body.client_id === 'string' && body.client_id ? body.client_id : random();
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(clientId)) return c.json({ error: 'Invalid client ID' }, 400);
    const confidential = body.is_confidential === true;
    const clientName = typeof body.client_name === 'string' && body.client_name.length <= 100 ? body.client_name : clientId;
    const allowedScopes = Array.isArray(body.allowed_scopes) && body.allowed_scopes.length > 0 &&
        body.allowed_scopes.every(scope => typeof scope === 'string' && KNOWN_SCOPES.includes(scope))
      ? body.allowed_scopes
      : KNOWN_SCOPES;
    const grantTypes = Array.isArray(body.grant_types) && body.grant_types.length > 0 &&
        body.grant_types.every(grant => typeof grant === 'string' && SUPPORTED_GRANT_TYPES.includes(grant))
      ? body.grant_types
      : SUPPORTED_GRANT_TYPES;
    // Fail closed: a new client gets only `sub` until claims are explicitly
    // allowed. `sub` itself is implicit and therefore not stored in the list.
    let allowedClaims: string[];
    try {
      allowedClaims = body.allowed_claims === undefined ? [] : parseAllowedClaims(body.allowed_claims);
    } catch (error) {
      return c.json({ error: error instanceof InvalidClaimsError ? error.message : 'Invalid allowed_claims' }, 400);
    }
    const secret = confidential ? random() : null;
    const secretHash = secret ? await sha256url(secret) : null;
    try {
      const result = await c.env.DB.prepare(`INSERT INTO oauth_clients
        (client_id, client_secret_hash, client_name, redirect_uris, allowed_scopes, allowed_claims, is_confidential, pkce_required, grant_types)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`)
        .bind(clientId, secretHash, clientName, JSON.stringify(redirectUris), JSON.stringify(allowedScopes), JSON.stringify(allowedClaims), confidential ? 1 : 0, JSON.stringify(grantTypes)).run();
      if (result.meta.changes !== 1) return c.json({ error: 'Client already exists' }, 409);
    } catch { return c.json({ error: 'Client already exists' }, 409); }
    return c.json({
      client_id: clientId,
      ...(secret ? { client_secret: secret } : {}),
      client_name: clientName,
      redirect_uris: redirectUris,
      allowed_scopes: allowedScopes,
      allowed_claims: allowedClaims,
      // Per-client disclosure: the allowlisted UserInfo claims (aside from the
      // implicit `sub`). Discovery's global claims_supported stays unchanged.
      claims_supported: allowedClaims,
      is_confidential: confidential,
      pkce_required: true,
      grant_types: grantTypes,
    }, 201);
  });

  // Trusted update of a client's UserInfo claim allowlist. This route lives on
  // the service-binding app only, never on the public OAuth origin.
  admin.post('/api/flaxia/oauth/clients/claims', bodyLimit({ maxSize: 2048 }), async c => {
    c.header('Cache-Control', 'no-store');
    let body: Record<string, unknown>;
    try { body = await c.req.json(); } catch { return c.json({ error: 'Invalid request' }, 400); }
    if (!body || typeof body !== 'object' || Array.isArray(body) ||
        typeof body.client_id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(body.client_id)) {
      return c.json({ error: 'Invalid request' }, 400);
    }
    let allowedClaims: string[];
    try {
      allowedClaims = parseAllowedClaims(body.allowed_claims);
    } catch (error) {
      return c.json({ error: error instanceof InvalidClaimsError ? error.message : 'Invalid allowed_claims' }, 400);
    }
    const result = await c.env.DB.prepare('UPDATE oauth_clients SET allowed_claims = ? WHERE client_id = ? AND revoked_at IS NULL')
      .bind(JSON.stringify(allowedClaims), body.client_id).run();
    if (result.meta.changes !== 1) return c.json({ error: 'Client not found' }, 404);
    return c.json({
      client_id: body.client_id,
      allowed_claims: allowedClaims,
      claims_supported: allowedClaims,
    });
  });

  admin.post('/api/flaxia/oauth/clients/revoke', bodyLimit({ maxSize: 512 }), async c => {
    c.header('Cache-Control', 'no-store');
    let body: { client_id?: unknown };
    try { body = await c.req.json(); } catch { return c.json({ error: 'Invalid request' }, 400); }
    if (!body || typeof body.client_id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(body.client_id)) return c.json({ error: 'Invalid request' }, 400);
    const now = new Date().toISOString();
    await c.env.DB.batch([
      c.env.DB.prepare('UPDATE oauth_clients SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL').bind(now, body.client_id),
      c.env.DB.prepare('DELETE FROM oauth_authorization_codes WHERE client_id = ?').bind(body.client_id),
      c.env.DB.prepare('DELETE FROM oauth_access_tokens WHERE client_id = ?').bind(body.client_id),
      c.env.DB.prepare('DELETE FROM oauth_refresh_tokens WHERE client_id = ?').bind(body.client_id),
    ]);
    return c.json({ success: true });
  });

  admin.post('/api/flaxia/oauth/keys/rotate', bodyLimit({ maxSize: 512 }), async c => {
    c.header('Cache-Control', 'no-store');
    // A D1-generated key cannot become the active signer while the secret is
    // configured. Refuse instead of silently returning a kid that will never
    // be used: rotate by adding a key to OIDC_SIGNING_KEYS and setting
    // `active_kid` (see docs/oauth-oidc.md).
    if (typeof c.env.OIDC_SIGNING_KEYS === 'string' && c.env.OIDC_SIGNING_KEYS.trim()) {
      return c.json({ error: 'Signing keys are managed by OIDC_SIGNING_KEYS; rotate the Worker secret instead' }, 409);
    }
    const pair = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    ) as CryptoKeyPair;
    const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey;
    const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey) as JsonWebKey;
    const kid = await sha256url(JSON.stringify(publicJwk));
    await c.env.DB.prepare('INSERT OR IGNORE INTO oauth_signing_keys (kid, public_jwk, private_jwk, created_at) VALUES (?, ?, ?, ?)')
      .bind(kid, JSON.stringify(publicJwk), JSON.stringify(privateJwk), new Date().toISOString()).run();
    return c.json({ kid });
  });

  admin.post('/api/flaxia/oauth/keys/revoke', bodyLimit({ maxSize: 512 }), async c => {
    c.header('Cache-Control', 'no-store');
    let body: { kid?: unknown };
    try { body = await c.req.json(); } catch { return c.json({ error: 'Invalid request' }, 400); }
    if (!body || typeof body.kid !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(body.kid)) return c.json({ error: 'Invalid request' }, 400);
    const result = await c.env.DB.prepare('UPDATE oauth_signing_keys SET revoked_at = ? WHERE kid = ? AND revoked_at IS NULL').bind(new Date().toISOString(), body.kid).run();
    return result.meta.changes === 1 ? c.json({ success: true }) : c.json({ error: 'Key not found' }, 404);
  });

  return admin;
}
