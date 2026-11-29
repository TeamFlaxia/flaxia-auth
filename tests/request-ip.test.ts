import { test } from 'node:test';
import assert from 'node:assert/strict';
import { trustedRequestIp } from '../src/util.ts';

const requestWith = (value?: string) => ({
  req: { header: (name: string) => name === 'CF-Connecting-IP' ? value : undefined },
});

test('trustedRequestIp accepts ordinary IPv4 and IPv6 client addresses', () => {
  assert.equal(trustedRequestIp(requestWith('192.0.2.1')), '192.0.2.1');
  assert.equal(trustedRequestIp(requestWith('2001:db8::1')), '2001:db8::1');
});

test('trustedRequestIp is fail-closed when the client IP is missing or malformed', () => {
  assert.equal(trustedRequestIp(requestWith()), null);
  assert.equal(trustedRequestIp(requestWith('not-an-ip')), null);
  assert.equal(trustedRequestIp(requestWith('192.0.2.1, 10.0.0.1')), null);
});

test('trustedRequestIp refuses oversized and non-address values', () => {
  assert.equal(trustedRequestIp(requestWith('a'.repeat(65))), null);
  assert.equal(trustedRequestIp(requestWith('2001:db8::1%eth0')), null);
});
