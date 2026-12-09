import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';

describe('Approov token checks', () => {
  const secret = crypto.randomBytes(32);
  const apiKey = 'token-test-api-key';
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

  const shapes = token => request(server)
    .get('/v3/shapes')
    .set('Api-Key', apiKey)
    .set('Approov-Token', token);

  test('accepts a token signed with the secret that has an exp', async () => {
    const response = await shapes(jwt.sign({ did: 'device' }, secret, { expiresIn: '1m' }));

    expect(response.status).toBe(200);
  });

  test('rejects an expired token', async () => {
    const response = await shapes(jwt.sign({ exp: Math.floor(Date.now() / 1000) - 60 }, secret));

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });

  test('rejects a token signed with another secret', async () => {
    const response = await shapes(jwt.sign({}, crypto.randomBytes(32), { expiresIn: '1m' }));

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });

  test('rejects an unsigned token', async () => {
    const response = await shapes(jwt.sign({ exp: Math.floor(Date.now() / 1000) + 60 }, null, { algorithm: 'none' }));

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });

  test('rejects a token without exp', async () => {
    const response = await shapes(jwt.sign({ did: 'device' }, secret));

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });

  test('treats a fetch status in the token header as no token and reports it', async () => {
    const response = await shapes('NO_NETWORK');

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('missing approov token (approov status: no_network)');
  });

  test('does not take a word that is not a fetch status for one', async () => {
    const response = await shapes('undefined');

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });

  test('ignores an Approov-Status header that is not a fetch status', async () => {
    const response = await request(server)
      .get('/v3/shapes')
      .set('Api-Key', apiKey)
      .set('Approov-Status', 'whatever');

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('missing approov token');
  });

  test('treats an empty token header as no token', async () => {
    const response = await request(server)
      .get('/v3/shapes')
      .set('Api-Key', apiKey)
      .set('Approov-Token', '');

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('missing approov token');
  });

  test('reports an Approov-Status header sent with no token', async () => {
    const response = await request(server)
      .get('/v3/shapes')
      .set('Api-Key', apiKey)
      .set('Approov-Status', 'poor_network');

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('missing approov token (approov status: poor_network)');
  });

  test('rejects a token whose exp is not a number', async () => {
    // jsonwebtoken refuses to sign a string exp, so build the HS256 token by hand
    const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const unsigned = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: 'never' })}`;
    const signature = crypto.createHmac('sha256', secret).update(unsigned).digest('base64url');
    const response = await shapes(`${unsigned}.${signature}`);

    expect(response.status).toBe(400);
    expect(response.body.status).toBe('invalid approov token');
  });
});
