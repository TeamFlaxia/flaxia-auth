import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  InvalidClaimsError,
  KNOWN_USERINFO_CLAIMS,
  MAX_ALLOWED_CLAIMS,
  parseAllowedClaims,
  userInfoClaimsFor,
} from '../src/oauth/claims.ts';

const user = {
  id: 'user-1',
  username: 'ExampleUser',
  display_name: 'Example User',
  email: 'user@example.com',
};

test('the known UserInfo claims are the legacy profile and email set', () => {
  assert.deepEqual([...KNOWN_USERINFO_CLAIMS], ['preferred_username', 'name', 'email', 'email_verified']);
});

test('allowed claims parse from request arrays and stored JSON', () => {
  const expected = ['preferred_username', 'email'];
  assert.deepEqual(parseAllowedClaims(expected), expected);
  assert.deepEqual(parseAllowedClaims(JSON.stringify(expected)), expected);
  assert.deepEqual(parseAllowedClaims([]), []);
  assert.deepEqual(parseAllowedClaims('[]'), []);
});

test('allowlists de-duplicate and ignore the implicit sub claim', () => {
  assert.deepEqual(parseAllowedClaims(['sub', 'email', 'sub', 'email']), ['email']);
  assert.deepEqual(parseAllowedClaims('["sub"]'), []);
});

test('unknown, malformed and oversized allowlists are rejected', () => {
  for (const value of [['address'], '["address"]', ['email', 7], null, 'not json', { email: true }]) {
    assert.throws(() => parseAllowedClaims(value), InvalidClaimsError, String(value));
  }
  assert.throws(() => parseAllowedClaims(Array(MAX_ALLOWED_CLAIMS + 1).fill('email')), InvalidClaimsError);
  assert.equal(new InvalidClaimsError('bad').status, 400);
});

test('sub is always returned, even for an empty allowlist', () => {
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile', 'email'], []), { sub: 'user-1' });
  assert.deepEqual(userInfoClaimsFor(user, ['openid'], '[]'), { sub: 'user-1' });
});

test('claims require both the scope and the allowlist entry', () => {
  const allowed = ['preferred_username', 'name', 'email', 'email_verified'];
  assert.deepEqual(userInfoClaimsFor(user, ['openid'], allowed), { sub: 'user-1' });
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile'], allowed), {
    sub: 'user-1',
    preferred_username: 'ExampleUser',
    name: 'Example User',
  });
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'email'], allowed), {
    sub: 'user-1',
    email: 'user@example.com',
    email_verified: false,
  });
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile', 'email'], ['email', 'email_verified']), {
    sub: 'user-1',
    email: 'user@example.com',
    email_verified: false,
  });
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile', 'email'], ['preferred_username', 'name']), {
    sub: 'user-1',
    preferred_username: 'ExampleUser',
    name: 'Example User',
  });
});

test('email_verified is never true and email claims need an email address', () => {
  const noEmail = { ...user, email: null };
  const allowed = ['email', 'email_verified'];
  assert.deepEqual(userInfoClaimsFor(noEmail, ['openid', 'email'], allowed), { sub: 'user-1' });
  const claims = userInfoClaimsFor({ ...user, email: 'a@example.com' }, ['openid', 'email'], ['email_verified']);
  assert.equal(claims.email_verified, false);
  assert.equal('email' in claims, false);
});

test('malformed stored allowlists fail closed', () => {
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile', 'email'], 'not json'), { sub: 'user-1' });
  assert.deepEqual(userInfoClaimsFor(user, ['openid', 'profile', 'email'], '["address"]'), { sub: 'user-1' });
});
