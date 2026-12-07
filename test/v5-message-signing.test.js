import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { accountKeyFor, signLikeLayer } from './helpers/layer-signer.js';

// Each request here is signed the way a released service layer signs it. The profiles come from the default
// signing factory of each layer version (see test/helpers/layer-signer.js).
describe('v5 HTTP message signatures', () => {
  const secret = crypto.randomBytes(32);
  const accountSecret = crypto.randomBytes(64);
  const apiKey = 'v5-test-api-key';
  const host = 'shapes.test';
  const deviceId = crypto.randomBytes(16).toString('base64');
  const installKeys = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const ipk = installKeys.publicKey.toString('base64');
  const keys = { installPrivateKey: installKeys.privateKey, accountKey: accountKeyFor(accountSecret, deviceId) };
  let server;

  beforeAll(async () => {
    process.env.APPROOV_SECRET = secret.toString('base64');
    process.env.API_KEY = apiKey;
    process.env.ENFORCE_APPROOV = 'true';
    process.env.ENFORCE_HTTPS = 'false';
    process.env.HTTPS_MODE = 'direct';
    process.env.HTTP_PORT = '0';
    process.env.ENABLE_LOGGING = 'false';

    ({ httpServer: server } = await import('../server/index.js'));
  });

  afterAll(() => new Promise(resolve => server.close(resolve)));

  beforeEach(() => {
    process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET = accountSecret.toString('base64url');
    process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_KEY_ID = 'A8362-';
  });

  afterEach(() => {
    delete process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET;
    delete process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_KEY_ID;
  });

  const tokenFor = (claims = {}) => jwt.sign({ did: deviceId, ipk, mskid: 'A8362-', ...claims }, secret, { expiresIn: '1m' });

  // Sends GET <path> to the server, signed for <signedUri> (by default the URI of the request itself).
  const signedRequest = async ({ path = '/v5/shapes', signedUri, claims, headers = {}, signKeys = keys, ...options } = {}) => {
    const token = tokenFor(claims);
    const requestHeaders = { 'approov-token': token, 'approov-traceid': 'AQAAAtraceid', ...headers };
    if (options.withoutTrace) {
      delete requestHeaders['approov-traceid'];
    }
    const signature = signLikeLayer(
      { method: 'GET', targetUri: signedUri || `https://${host}${path}`, headers: requestHeaders },
      signKeys,
      options
    );
    const pending = request(server).get(path).set('Host', host).set('Api-Key', apiKey);
    for (const [name, value] of Object.entries({ ...requestHeaders, ...signature })) {
      pending.set(name, value);
    }
    return pending;
  };

  const expectValid = response => {
    expect(response.body.status).toMatch(/approoved with valid message signature/);
    expect(response.status).toBe(200);
  };

  const expectRejected = (response, status) => {
    expect(response.status).toBe(400);
    expect(response.body.status).toBe(status);
  };

  describe('requests from released service layers', () => {
    test('okhttp, retrofit and Apple 3.5.x: install, alg first, byte sequence', async () => {
      expectValid(await signedRequest({ paramOrder: 'alg-first' }));
    });

    test('okhttp 3.5.2-3.5.7 and React Native Android 3.5.8-3.5.9: signature as a quoted string', async () => {
      expectValid(await signedRequest({ encoding: 'quoted-string' }));
    });

    test('3.7.x: install, alg last', async () => {
      expectValid(await signedRequest({ paramOrder: 'alg-last' }));
    });

    test('3.7.x combined: install and account members', async () => {
      expectValid(await signedRequest({ members: ['install', 'account'], paramOrder: 'alg-last' }));
    });

    test('3.7.x account only, from a device whose install key cannot sign', async () => {
      expectValid(await signedRequest({ members: ['account'] }));
    });

    test('account only, when the account has no install public key', async () => {
      expectValid(await signedRequest({ members: ['account'], claims: { ipk: undefined } }));
    });

    test('Apple layers: explicit :443 in the signed target URI', async () => {
      expectValid(await signedRequest({ signedUri: `https://${host}:443/v5/shapes` }));
    });

    test('Flutter: no trace header, empty-body Content-Digest on a GET', async () => {
      const digest = `sha-256=:${crypto.createHash('sha256').update('').digest('base64')}:`;
      expectValid(await signedRequest({
        withoutTrace: true,
        headers: { 'content-digest': digest },
        components: ['@method', '@target-uri', 'approov-token', 'content-digest']
      }));
    });

    test('quickstart URL with a trailing slash', async () => {
      expectValid(await signedRequest({ path: '/v5/shapes/' }));
    });

    test('URL with a query string', async () => {
      expectValid(await signedRequest({ path: '/v5/shapes?color=red&n=1' }));
    });

    test('device clock two minutes behind', async () => {
      expectValid(await signedRequest({ created: Math.floor(Date.now() / 1000) - 120 }));
    });

    test('signature over @path instead of @target-uri', async () => {
      expectValid(await signedRequest({ components: ['@method', '@path', 'approov-token'] }));
    });
  });

  describe('requests that must be rejected', () => {
    test('a missing signature when the token contains an ipk', async () => {
      const response = await request(server)
        .get('/v5/shapes')
        .set('Api-Key', apiKey)
        .set('Approov-Token', tokenFor());

      expectRejected(response, 'malformed message signature');
    });

    test('a signature made for a different path', async () => {
      expectRejected(await signedRequest({ signedUri: `https://${host}/v5/other` }), 'invalid message signature');
    });

    test('a signature made for a different host', async () => {
      expectRejected(await signedRequest({ signedUri: 'https://other.test/v5/shapes' }), 'invalid message signature');
    });

    test('a signature that binds neither the path nor the target URI', async () => {
      expectRejected(await signedRequest({ components: ['@method', 'approov-token'] }), 'malformed message signature');
    });

    test('a signature that does not cover the Approov token', async () => {
      expectRejected(await signedRequest({ components: ['@method', '@target-uri'] }),
        'invalid message signature: signature does not cover the approov token');
    });

    test('a signature older than five minutes', async () => {
      expectRejected(await signedRequest({ created: Math.floor(Date.now() / 1000) - 600 }),
        'invalid message signature: signature too old');
    });

    test('a signature created ten minutes in the future', async () => {
      expectRejected(await signedRequest({ created: Math.floor(Date.now() / 1000) + 600 }),
        'invalid message signature: signature created in the future');
    });

    test('an install signature from another key', async () => {
      const other = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1', privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'der' } });
      expectRejected(await signedRequest({ signKeys: { ...keys, installPrivateKey: other.privateKey } }), 'invalid message signature');
    });

    test('a valid install member next to a bad account member', async () => {
      expectRejected(await signedRequest({
        members: ['install', 'account'],
        signKeys: { ...keys, accountKey: crypto.randomBytes(64) }
      }), 'invalid message signature');
    });

    test('an account member signed with the account secret instead of the device key', async () => {
      expectRejected(await signedRequest({ members: ['account'], signKeys: { ...keys, accountKey: accountSecret } }),
        'invalid message signature');
    });

    test('an account member for another device', async () => {
      expectRejected(await signedRequest({ members: ['account'], claims: { did: crypto.randomBytes(16).toString('base64') } }),
        'invalid message signature');
    });

    test('only an account member when the server has no account secret', async () => {
      delete process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET;
      expectRejected(await signedRequest({ members: ['account'] }), 'no verifiable message signature');
    });

    test('a malformed ipk claim', async () => {
      expectRejected(await signedRequest({ claims: { ipk: 'not-a-public-key' } }), 'invalid message signature public key');
    });
  });

  // Every Approov account shares the Shapes token secret, but each has its own message signing secret. The server
  // holds at most one account's secret, so it must not judge account signatures from other accounts.
  describe('account signatures from other accounts', () => {
    const otherAccountKeys = { ...keys, accountKey: crypto.randomBytes(64) };

    test('pass on the install member, with the account member not verified', async () => {
      expectValid(await signedRequest({
        members: ['install', 'account'],
        claims: { mskid: 'OTHER1' },
        signKeys: otherAccountKeys
      }));
    });

    test('need no signature when the token has no ipk', async () => {
      const response = await signedRequest({
        members: ['account'],
        claims: { mskid: 'OTHER1', ipk: undefined },
        signKeys: otherAccountKeys
      });

      expect(response.status).toBe(200);
      expect(response.body.status).toMatch(/approoved without message signature/);
    });

    test('are rejected as unverifiable when the token has an ipk but only an account member is sent', async () => {
      expectRejected(await signedRequest({
        members: ['account'],
        claims: { mskid: 'OTHER1' },
        signKeys: otherAccountKeys
      }), 'no verifiable message signature');
    });
  });

  describe('requests that need no signature', () => {
    test('a token without ipk or mskid', async () => {
      const response = await request(server)
        .get('/v5/shapes')
        .set('Api-Key', apiKey)
        .set('Approov-Token', jwt.sign({ did: deviceId }, secret, { expiresIn: '1m' }));

      expect(response.status).toBe(200);
      expect(response.body.status).toMatch(/approoved without message signature/);
    });

    test('a token with mskid but no ipk when the server has no account secret', async () => {
      delete process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET;
      const response = await request(server)
        .get('/v5/shapes')
        .set('Api-Key', apiKey)
        .set('Approov-Token', tokenFor({ ipk: undefined }));

      expect(response.status).toBe(200);
      expect(response.body.status).toMatch(/approoved without message signature/);
    });
  });

  test('keeps the single health endpoint public', async () => {
    const response = await request(server).get('/hello');

    expect(response.status).toBe(200);
    expect(response.text).toBe('Hello, World!');
  });

  test('requires the API key before other v5 checks', async () => {
    const response = await request(server).get('/v5/shapes');

    expectRejected(response, 'missing the api key in the request');
  });
});
