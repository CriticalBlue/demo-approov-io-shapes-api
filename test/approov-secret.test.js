import crypto from 'crypto';
import { assertApproovSecret, verifyToken } from '../server/auth.js';

const base64url = (value) => Buffer.from(value).toString('base64url');

// Builds an HS256 token by hand, because jsonwebtoken refuses to sign with an empty key.
const signHs256 = (claims, key) => {
  const unsigned = `${base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${base64url(JSON.stringify(claims))}`;
  const signature = crypto.createHmac('sha256', key).update(unsigned).digest('base64url');
  return `${unsigned}.${signature}`;
};

const claims = () => ({
  iss: 'quickstart-test.approov.io',
  exp: Math.floor(Date.now() / 1000) + 3600
});

const withSecret = (value, fn) => {
  const previous = process.env.APPROOV_SECRET;
  if (value === undefined) {
    delete process.env.APPROOV_SECRET;
  } else {
    process.env.APPROOV_SECRET = value;
  }
  try {
    return fn();
  } finally {
    if (previous === undefined) {
      delete process.env.APPROOV_SECRET;
    } else {
      process.env.APPROOV_SECRET = previous;
    }
  }
};

test.each([
  ['unset', undefined],
  ['empty', ''],
  ['shorter than 32 bytes', Buffer.from('APPROOV_SECRET').toString('base64')]
])('startup refuses an Approov secret that is %s', (_, secret) => {
  withSecret(secret, () => {
    expect(() => assertApproovSecret()).toThrow(/at least 32 bytes/);
  });
});

test('startup accepts a 32 byte Approov secret', () => {
  withSecret(crypto.randomBytes(32).toString('base64'), () => {
    expect(() => assertApproovSecret()).not.toThrow();
  });
});

test('a token signed with an empty key is rejected when the secret is empty', () => {
  withSecret('', () => {
    const ctx = { headers: { 'approov-token': signHs256(claims(), Buffer.alloc(0)) } };
    expect(verifyToken(ctx)).toEqual({ valid: false, status: 'approov secret not configured' });
  });
});

test('a token signed with the configured secret is accepted', () => {
  const secret = crypto.randomBytes(32);
  withSecret(secret.toString('base64'), () => {
    const ctx = { headers: { 'approov-token': signHs256(claims(), secret) } };
    expect(verifyToken(ctx).valid).toBe(true);
  });
});
