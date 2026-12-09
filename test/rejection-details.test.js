import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { accountKeyFor, signLikeLayer } from './helpers/layer-signer.js';

// Every rejection keeps its short `status` (the quickstart apps show it) and adds an `error` object that says which
// check failed, why, and what to check next.
describe('rejection details', () => {
  const secret = crypto.randomBytes(32);
  const apiKey = 'rejection-test-api-key';
  const host = 'shapes.test';
  const deviceId = crypto.randomBytes(16).toString('base64');
  const installKeys = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const ipk = installKeys.publicKey.toString('base64');
  const keys = { installPrivateKey: installKeys.privateKey, accountKey: accountKeyFor(crypto.randomBytes(64), deviceId) };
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

  const token = (claims = {}, options = { expiresIn: '1m' }) => jwt.sign({ did: deviceId, ...claims }, secret, options);

  const v3 = (headers = {}) => {
    const pending = request(server).get('/v3/shapes');
    for (const [name, value] of Object.entries(headers)) {
      pending.set(name, value);
    }
    return pending;
  };

  const v5Signed = (options = {}) => {
    const approovToken = token({ ipk, ...options.claims });
    const signature = signLikeLayer(
      { method: 'GET', targetUri: options.signedUri || `https://${host}/v5/shapes`, headers: { 'approov-token': approovToken } },
      keys,
      options
    );
    return request(server).get('/v5/shapes').set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', approovToken).set(signature);
  };

  // Checks the parts every rejection shares and returns the error object.
  const rejection = (response, status, stage, code) => {
    expect(response.status).toBe(400);
    expect(response.body.status).toBe(status);
    expect(response.body.error).toMatchObject({ stage, code });
    expect(response.body.error.reason).toEqual(expect.any(String));
    expect(response.body.error.hint).toEqual(expect.any(String));
    expect(response.body.error.request_id).toBe(response.headers['x-request-id']);
    const text = JSON.stringify(response.body);
    expect(text).not.toContain(apiKey);
    expect(text).not.toContain(secret.toString('base64'));
    return response.body.error;
  };

  describe('API key', () => {
    test('missing', async () => {
      const response = await request(server).get('/v5/shapes');

      const error = rejection(response, 'missing the api key in the request', 'api_key', 'api_key_missing');
      expect(error.hint).toMatch(/Api-Key header/);
    });

    test('wrong', async () => {
      const response = await request(server).get('/v5/shapes').set('Api-Key', 'not-the-key');

      const error = rejection(response, 'invalid api key', 'api_key', 'api_key_invalid');
      expect(error.hint).toMatch(/secure string/);
    });
  });

  describe('Approov token', () => {
    test('missing', async () => {
      const error = rejection(await v3({ 'Api-Key': apiKey }), 'missing approov token', 'approov_token', 'token_missing');

      expect(error.reason).toBe('the request has no Approov-Token header');
      expect(error.approov_status).toBeUndefined();
      expect(error.hint).toMatch(/cannot tell why/);
      expect(error.hint).toMatch(/setUseApproovStatusIfNoToken/);
    });

    test('missing, with the fetch status the SDK reported', async () => {
      const error = rejection(await v3({ 'Api-Key': apiKey, 'Approov-Token': 'NO_NETWORK' }),
        'missing approov token (approov status: no_network)', 'approov_token', 'token_missing');

      expect(error.approov_status).toBe('no_network');
      expect(error.hint).toMatch(/network/);
    });

    test('missing, with a fetch status that has no specific hint, repeats the status and guesses nothing', async () => {
      const error = rejection(await v3({ 'Api-Key': apiKey, 'Approov-Status': 'internal_error' }),
        'missing approov token (approov status: internal_error)', 'approov_token', 'token_missing');

      expect(error.approov_status).toBe('internal_error');
      expect(error.hint).toBe('The SDK did not get a token and reported internal_error.');
    });

    test('expired', async () => {
      const expired = token({ exp: Math.floor(Date.now() / 1000) - 90 }, {});
      const error = rejection(await v3({ 'Api-Key': apiKey, 'Approov-Token': expired }),
        'invalid approov token', 'approov_token', 'token_expired');

      expect(error.expired_seconds_ago).toBeGreaterThanOrEqual(90);
      expect(error.expired_at).toEqual(expect.any(String));
      expect(error.hint).toMatch(/expired_seconds_ago/);
    });

    test('signed with another secret, as for a device that failed attestation', async () => {
      const other = jwt.sign({ did: deviceId }, crypto.randomBytes(32), { expiresIn: '1m' });
      const error = rejection(await v3({ 'Api-Key': apiKey, 'Approov-Token': other }),
        'invalid approov token', 'approov_token', 'token_signature_invalid');

      expect(error.hint).toMatch(/approov token -check/);
    });

    test('not a JWT', async () => {
      const error = rejection(await v3({ 'Api-Key': apiKey, 'Approov-Token': 'Bearer abc.def' }),
        'invalid approov token', 'approov_token', 'token_malformed');

      expect(error.hint).toMatch(/exactly as the SDK/);
    });

    test('without exp', async () => {
      rejection(await v3({ 'Api-Key': apiKey, 'Approov-Token': token({}, {}) }),
        'invalid approov token', 'approov_token', 'token_no_expiry');
    });
  });

  describe('message signature', () => {
    test('missing when the token has an ipk', async () => {
      const response = await request(server).get('/v5/shapes').set('Api-Key', apiKey)
        .set('Approov-Token', token({ ipk }));

      const error = rejection(response, 'malformed message signature', 'message_signature', 'signature_missing');
      expect(error.hint).toMatch(/setInstallPubKey/);
    });

    test('does not match the request the server received', async () => {
      const error = rejection(await v5Signed({ signedUri: 'https://other.test/v5/shapes' }),
        'invalid message signature', 'message_signature', 'signature_mismatch');

      expect(error.covered_components).toEqual(['@method', '@target-uri', 'approov-token']);
      expect(error.signature_base).toContain(`"@target-uri": https://${host}/v5/shapes`);
      expect(error.hint).toMatch(/signature_base/);
    });

    test('created too long ago', async () => {
      const error = rejection(await v5Signed({ created: Math.floor(Date.now() / 1000) - 900 }),
        'invalid message signature: signature too old', 'message_signature', 'signature_time');

      expect(error.difference_seconds).toBeLessThanOrEqual(-900);
      expect(error.hint).toMatch(/clock/);
    });

    test('does not cover the Approov token', async () => {
      rejection(await v5Signed({ components: ['@method', '@target-uri'] }),
        'invalid message signature: signature does not cover the approov token', 'message_signature', 'token_not_covered');
    });

    test('only an account signature', async () => {
      const error = rejection(await v5Signed({ members: ['account'] }),
        'install message signature required: account signatures are not checked by this API',
        'message_signature', 'install_signature_required');

      expect(error.hint).toMatch(/installation/);
    });

    test('a body too large to check its Content-Digest', async () => {
      const body = 'x'.repeat(20000);
      const digest = `sha-256=:${crypto.createHash('sha256').update(body).digest('base64')}:`;
      const approovToken = token({ ipk });
      const signature = signLikeLayer(
        { method: 'GET', targetUri: `https://${host}/v5/shapes`, headers: { 'approov-token': approovToken, 'content-digest': digest } },
        keys,
        { components: ['@method', '@target-uri', 'approov-token', 'content-digest'] }
      );
      const response = await request(server).get('/v5/shapes').set('Host', host).set('Api-Key', apiKey)
        .set('Approov-Token', approovToken).set('Content-Digest', digest).set(signature)
        .set('Content-Type', 'text/plain').send(body);

      const error = rejection(response, 'request body over 16384 bytes, too large to check its digest',
        'message_signature', 'body_too_large');
      expect(error).toMatchObject({ body_bytes: 20000, max_body_bytes: 16384 });
      expect(error.hint).toMatch(/max_body_bytes/);
    });

    test('a malformed ipk claim', async () => {
      rejection(await v5Signed({ claims: { ipk: 'not-a-key' } }),
        'invalid message signature public key', 'message_signature', 'invalid_ipk');
    });
  });

  describe('routes', () => {
    test('an unknown route lists the supported endpoints', async () => {
      const response = await request(server).get('/v4/shapes');

      expect(response.status).toBe(404);
      expect(response.body.status).toBe('route not found');
      expect(response.body.error).toMatchObject({ stage: 'routing', code: 'route_not_found' });
      expect(response.body.error.supported_endpoints).toContain('GET /v5/shapes');
      expect(response.body.error.hint).toBe('This path is not one of the supported endpoints.');
      expect(response.body.error.request_id).toBe(response.headers['x-request-id']);
    });

    test('a wrong method says which methods are allowed', async () => {
      const response = await request(server).post('/v5/shapes');

      expect(response.status).toBe(405);
      expect(response.body.error).toMatchObject({ stage: 'routing', code: 'method_not_allowed' });
      expect(response.body.error.hint).toMatch(/GET/);
    });
  });

  describe('successful requests', () => {
    test('have no error object', async () => {
      const response = await v5Signed();

      expect(response.status).toBe(200);
      expect(response.body.error).toBeUndefined();
    });

    test('/hello stays plain text', async () => {
      const response = await request(server).get('/hello');

      expect(response.text).toBe('Hello, World!');
    });
  });
});
