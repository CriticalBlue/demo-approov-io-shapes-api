import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { accountKeyFor, signLikeLayer } from './helpers/layer-signer.js';

// /anything echoes the request and reports every Approov check without rejecting the request.
describe('/anything', () => {
  const secret = crypto.randomBytes(32);
  const apiKey = 'anything-test-api-key';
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
    process.env.ANYTHING_RATE_LIMIT_PER_MINUTE = '1000';

    ({ httpServer: server } = await import('../server/index.js'));
  });

  afterAll(() => new Promise(resolve => server.close(resolve)));

  const token = (claims = {}, options = { expiresIn: '1m' }) => jwt.sign({ did: deviceId, ...claims }, secret, options);

  // A request signed the way the service layers sign it, for the given path and method.
  const signed = ({ method = 'GET', path = '/anything', signedUri, claims, body, components, ...options } = {}) => {
    const approovToken = token({ ipk, ...claims });
    const headers = { 'approov-token': approovToken };
    if (body !== undefined) {
      headers['content-digest'] = `sha-256=:${crypto.createHash('sha256').update(body).digest('base64')}:`;
    }
    const signature = signLikeLayer(
      { method, targetUri: signedUri || `https://${host}${path}`, headers },
      keys,
      { components, ...options }
    );
    const pending = request(server)[method.toLowerCase()](path).set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', approovToken).set(signature);
    if (body !== undefined) {
      pending.set('Content-Digest', headers['content-digest']).set('Content-Type', 'application/json').send(body);
    }
    return pending;
  };

  test('a request with nothing in it is echoed, and the verdict says why /v5/shapes would reject it', async () => {
    const response = await request(server).get('/anything');

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({ method: 'GET', path: '/anything' });
    expect(response.body.request_id).toBe(response.headers['x-request-id']);
    expect(response.headers['content-type']).toMatch(/^application\/json/);
    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(response.body.approov.api_key).toMatchObject({ result: 'not_sent', error: { code: 'api_key_missing' } });
    expect(response.body.approov.approov_token).toMatchObject({ result: 'not_sent', error: { code: 'token_missing' } });
    expect(response.body.approov.message_signature).toMatchObject({ result: 'not_required', account: 'not_sent' });
    expect(response.body.approov.v5_shapes).toMatchObject({ result: 'rejected', error: { code: 'api_key_missing' } });
  });

  test('any method, path, query and body are echoed', async () => {
    const response = await request(server).post('/anything/some/path?a=1&b=two')
      .set('Content-Type', 'application/json').send('{"hello":"world"}');

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      method: 'POST',
      path: '/anything/some/path',
      query: { a: '1', b: 'two' },
      body: '{"hello":"world"}',
      json: { hello: 'world' }
    });
  });

  test('a binary body is echoed as base64', async () => {
    const bytes = Buffer.from([0xff, 0x00, 0xfe]);
    const response = await request(server).put('/anything').set('Content-Type', 'application/octet-stream').send(bytes);

    expect(response.body).toMatchObject({ body: bytes.toString('base64'), body_encoding: 'base64' });
  });

  test('headers added by proxies are left out and only named', async () => {
    const response = await request(server).get('/anything')
      .set('X-Forwarded-Server', 'internal-proxy-1').set('X-Real-Ip', '10.0.0.1').set('CF-Ray', 'abc')
      .set('X-Custom', 'kept').set('CF-Access-Client-Id', 'app-sent').set('Via', '1.1 app-proxy');

    expect(response.body.headers['x-custom']).toBe('kept');
    expect(response.body.headers['cf-access-client-id']).toBe('app-sent');
    expect(response.body.headers.via).toBe('1.1 app-proxy');
    expect(response.body.removed_proxy_headers).toEqual(['cf-ray', 'x-forwarded-server', 'x-real-ip']);
    expect(JSON.stringify(response.body)).not.toContain('internal-proxy-1');
  });

  test('the Approov-Status header is reported with the missing token', async () => {
    const response = await request(server).get('/anything').set('Api-Key', apiKey).set('Approov-Status', 'NO_NETWORK');

    expect(response.body.approov.api_key).toEqual({ result: 'valid' });
    expect(response.body.approov.approov_token).toMatchObject({ result: 'not_sent', approov_status: 'no_network' });
  });

  test('a valid install signature is reported with what it covered, and /v5/shapes would accept it', async () => {
    const response = await signed({ members: ['install', 'account'] });

    expect(response.status).toBe(200);
    expect(response.body.approov.approov_token).toMatchObject({ result: 'valid', claims: { did: deviceId, ipk } });
    expect(response.body.approov.message_signature).toMatchObject({
      result: 'valid',
      account: 'not_checked',
      covered_components: ['@method', '@target-uri', 'approov-token']
    });
    expect(response.body.approov.message_signature.signature_base).toContain(`"@target-uri": https://${host}/anything`);
    expect(response.body.approov.v5_shapes).toEqual({ result: 'accepted' });
  });

  test('a signed POST that covers Content-Digest is checked against the body', async () => {
    const body = '{"shape":"circle"}';
    const response = await signed({
      method: 'POST',
      path: '/anything/post',
      body,
      components: ['@method', '@target-uri', 'approov-token', 'content-digest']
    });

    expect(response.body.approov.message_signature).toMatchObject({ result: 'valid' });
    expect(response.body.approov.message_signature.covered_components).toContain('content-digest');
    expect(response.body.json).toEqual({ shape: 'circle' });
  });

  test('with two install signatures, the one that decides the result is the one shown', async () => {
    const approovToken = token({ ipk });
    // The server rebuilds each base from the request, so the members are told apart by their component order.
    const sign = components =>
      signLikeLayer({ method: 'GET', targetUri: `https://${host}/anything`, headers: { 'approov-token': approovToken } },
        keys, { components });
    const first = sign(['@method', '@target-uri', 'approov-token']);
    const second = sign(['@target-uri', '@method', 'approov-token']);
    const response = await request(server).get('/anything').set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', approovToken)
      .set('Signature-Input', `${first['Signature-Input']}, ${second['Signature-Input'].replace(/^install=/, 'sig2=')}`)
      .set('Signature', `${first.Signature}, ${second.Signature.replace(/^install=/, 'sig2=')}`);

    expect(response.body.approov.message_signature.result).toBe('valid');
    expect(response.body.approov.message_signature.covered_components).toEqual(['@method', '@target-uri', 'approov-token']);
  });

  test('a Content-Digest that does not match the body is reported, not rejected', async () => {
    const response = await request(server).post('/anything').set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', token({ ipk })).set('Content-Digest', 'sha-256=:AAAA:').send('changed');

    expect(response.status).toBe(200);
    expect(response.body.approov.message_signature).toMatchObject({
      result: 'invalid',
      error: { code: 'content_digest_mismatch' }
    });
  });

  test('a signature over another URL is reported with the base the server rebuilt', async () => {
    const response = await signed({ signedUri: 'https://other.test/anything' });

    expect(response.status).toBe(200);
    expect(response.body.approov.message_signature).toMatchObject({
      result: 'invalid',
      error: { code: 'signature_mismatch', hint: expect.any(String) }
    });
    expect(response.body.approov.v5_shapes).toMatchObject({ result: 'rejected', error: { code: 'signature_mismatch' } });
  });

  test('a missing signature with an ipk token is what /v5/shapes would reject', async () => {
    const response = await request(server).get('/anything').set('Api-Key', apiKey).set('Approov-Token', token({ ipk }));

    expect(response.body.approov.message_signature).toMatchObject({ result: 'invalid', error: { code: 'signature_missing' } });
  });

  test('an expired token shows its claims, read without the secret, and the signature is still checked', async () => {
    const expired = token({ ipk, exp: Math.floor(Date.now() / 1000) - 90 }, {});
    const signature = signLikeLayer(
      { method: 'GET', targetUri: `https://${host}/anything`, headers: { 'approov-token': expired } }, keys);
    const response = await request(server).get('/anything').set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', expired).set(signature);

    expect(response.body.approov.approov_token).toMatchObject({
      result: 'invalid',
      unverified_claims: { did: deviceId, ipk },
      error: { code: 'token_expired' }
    });
    expect(response.body.approov.message_signature).toMatchObject({
      result: 'valid',
      checked_with: 'the ipk claim of a token that did not verify'
    });
    expect(response.body.approov.v5_shapes).toMatchObject({ result: 'rejected', error: { code: 'token_expired' } });
  });

  test('a signature with a token that has no ipk is reported as not checked', async () => {
    const plain = token();
    const signature = signLikeLayer(
      { method: 'GET', targetUri: `https://${host}/anything`, headers: { 'approov-token': plain } }, keys);
    const response = await request(server).get('/anything').set('Host', host).set('Api-Key', apiKey)
      .set('Approov-Token', plain).set(signature);

    expect(response.body.approov.message_signature).toMatchObject({ result: 'not_checked' });
    expect(response.body.approov.v5_shapes).toEqual({ result: 'accepted' });
  });

  test('a body over the limit is refused with the limit', async () => {
    const response = await request(server).post('/anything').set('Content-Type', 'text/plain').send('x'.repeat(20000));

    expect(response.status).toBe(413);
    expect(response.body.error).toMatchObject({ code: 'body_too_large', max_body_bytes: 16384 });
  });

  test('too many requests from one IP are refused with Retry-After', async () => {
    process.env.ANYTHING_RATE_LIMIT_PER_MINUTE = '1';
    try {
      await request(server).get('/anything');
      const response = await request(server).get('/anything');

      expect(response.status).toBe(429);
      expect(response.body.error).toMatchObject({ code: 'rate_limited' });
      expect(Number(response.headers['retry-after'])).toBeGreaterThan(0);
    } finally {
      process.env.ANYTHING_RATE_LIMIT_PER_MINUTE = '1000';
    }
  });

  test('an unknown route lists /anything', async () => {
    const response = await request(server).get('/v4/anything');

    expect(response.body.error.supported_endpoints).toContain('ANY /anything/<path>');
  });
});
