// Per-client UserInfo claim allowlist.
//
// Scopes are the primary gate: `profile` and `email` decide which groups of
// claims *may* be disclosed. The allowlist stored on the client is an upper
// bound on top of that gate and can never add a claim a scope did not grant.
// `sub` is always present in UserInfo and is therefore not configurable.
//
// ID tokens deliberately stay minimal (iss/sub/aud/iat/exp/nonce) for
// backwards compatibility; this module only controls UserInfo and the consent
// disclosure of those UserInfo claims.

export const KNOWN_USERINFO_CLAIMS = ['preferred_username', 'name', 'email', 'email_verified'] as const;
export const MAX_ALLOWED_CLAIMS = 16;

export class InvalidClaimsError extends Error {
  readonly status = 400;

  constructor(message: string) {
    super(message);
    this.name = 'InvalidClaimsError';
  }
}

/**
 * Validate an allowlist supplied either as a request array or as the stored
 * JSON string. Unknown claims are rejected, duplicates and `sub` are ignored.
 */
export function parseAllowedClaims(value: unknown): string[] {
  let parsed: unknown = value;
  if (typeof parsed === 'string') {
    try {
      parsed = JSON.parse(parsed);
    } catch {
      throw new InvalidClaimsError('allowed_claims must be a JSON array of strings');
    }
  }
  if (!Array.isArray(parsed)) throw new InvalidClaimsError('allowed_claims must be an array');
  if (parsed.length > MAX_ALLOWED_CLAIMS) throw new InvalidClaimsError(`allowed_claims must have at most ${MAX_ALLOWED_CLAIMS} entries`);

  const claims: string[] = [];
  for (const item of parsed) {
    if (typeof item !== 'string') throw new InvalidClaimsError('allowed_claims entries must be strings');
    // `sub` is implicit for every client, so accepting it has no effect.
    if (item === 'sub') continue;
    if (!(KNOWN_USERINFO_CLAIMS as readonly string[]).includes(item)) {
      throw new InvalidClaimsError(`unknown claim: ${item}`);
    }
    if (!claims.includes(item)) claims.push(item);
  }
  return claims;
}

// Stored data is trusted to come from parseAllowedClaims, but a malformed row
// must fail closed rather than disclose more than the client is allowed to see.
function storedAllowedClaims(value: string | readonly string[]): string[] {
  try {
    return parseAllowedClaims(value);
  } catch {
    return [];
  }
}

export type UserInfoSubject = {
  id: string;
  username: string;
  display_name: string | null;
  email: string | null;
};

/** Compute exactly the claims UserInfo returns, in a form reusable by consent. */
export function userInfoClaimsFor(
  user: UserInfoSubject,
  scopes: readonly string[],
  allowed: string | readonly string[],
): Record<string, unknown> {
  const permitted = storedAllowedClaims(allowed);
  const claims: Record<string, unknown> = { sub: user.id };
  if (scopes.includes('profile')) {
    if (permitted.includes('preferred_username')) claims.preferred_username = user.username;
    if (permitted.includes('name')) claims.name = user.display_name;
  }
  // Email is never verified by this service, so email_verified is always
  // false. Accounts without an email must not get either email claim.
  if (scopes.includes('email') && user.email) {
    if (permitted.includes('email')) claims.email = user.email;
    if (permitted.includes('email_verified')) claims.email_verified = false;
  }
  return claims;
}
