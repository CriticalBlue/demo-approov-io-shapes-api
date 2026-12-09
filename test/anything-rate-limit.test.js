import { jest } from '@jest/globals';
import crypto from 'crypto';
import request from 'supertest';

// The /anything rate limit counts requests per client IP in a fixed one-minute window. The client IP comes from
// X-Forwarded-For here, as it does behind the reverse proxy, so each test can use its own IP.
describe('/anything rate limit', () => {
  const limit = 3;
  const minute = 60000;
  let server;
  let now;
  let testNumber = 0;

  beforeAll(async () => {
    process.env.APPROOV_SECRET = crypto.randomBytes(32).toString('base64');
    process.env.API_KEY = 'rate-limit-test-api-key';
    process.env.ENFORCE_HTTPS = 'false';
    process.env.HTTPS_MODE = 'direct';
    process.env.HTTP_PORT = '0';
    process.env.ENABLE_LOGGING = 'false';
    process.env.TRUST_PROXY = 'true';
    process.env.ANYTHING_RATE_LIMIT_PER_MINUTE = String(limit);

    ({ httpServer: server } = await import('../server/index.js'));
  });

  afterAll(() => new Promise(resolve => server.close(resolve)));

  beforeEach(() => {
    // Start each test 10 s into its own minute, so no test shares a window with another.
    testNumber += 10;
    now = (Math.floor(Date.now() / minute) + testNumber) * minute + 10000;
    jest.spyOn(Date, 'now').mockImplementation(() => now);
  });

  afterEach(() => jest.restoreAllMocks());

  const from = ip => request(server).get('/anything').set('X-Forwarded-For', ip);

  test('allows the limit and refuses the next request, with the seconds left in the minute', async () => {
    for (let i = 1; i <= limit; i++) {
      expect((await from('203.0.113.1')).status).toBe(200);
    }
    const refused = await from('203.0.113.1');

    expect(refused.status).toBe(429);
    expect(refused.body.error).toMatchObject({ code: 'rate_limited' });
    expect(refused.headers['retry-after']).toBe('50');
  });

  test('counts each client IP on its own', async () => {
    for (let i = 1; i <= limit; i++) {
      await from('203.0.113.2');
    }

    expect((await from('203.0.113.2')).status).toBe(429);
    expect((await from('203.0.113.3')).status).toBe(200);
  });

  test('starts again in the next minute', async () => {
    for (let i = 1; i <= limit; i++) {
      await from('203.0.113.4');
    }
    expect((await from('203.0.113.4')).status).toBe(429);

    now += minute;
    expect((await from('203.0.113.4')).status).toBe(200);
  });
});
