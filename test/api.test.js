import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';

const approovSecret = crypto.randomBytes(32);
const apiKey = 'test-api-key';

process.env.APPROOV_SECRET = approovSecret.toString('base64');
process.env.API_KEY = apiKey;
process.env.HTTP_PORT = '0';
process.env.ENFORCE_HTTPS = 'false';
process.env.ENFORCE_APPROOV = 'true';
process.env.ENABLE_LOGGING = 'false';

const { httpServer: server } = await import('../server/index.js');

afterAll(() => new Promise(resolve => server.close(resolve)));

const shapes = [ 'Circle', 'Rectangle', 'Square', 'Triangle' ];
const approovToken = () => jwt.sign({
  iss: 'quickstart-test.approov.io',
  aud: 'shapes.approov.io',
  sub: 'approov|test-device|com.approov.quickstart'
}, approovSecret, { expiresIn: '1h' });

test('GET /hello is the single public connection check', async () => {
  const response = await request(server).get('/hello');

  expect(response.status).toBe(200);
  expect(response.type).toMatch(/^text\/plain/);
  expect(response.text).toBe('Hello, World!');
  expect(response.headers['x-request-id']).toBeTruthy();
});

test('GET /v1/shapes returns a shape for a valid API key', async () => {
  const response = await request(server)
    .get('/v1/shapes')
    .set('Api-Key', apiKey);

  expect(response.status).toBe(200);
  expect(shapes).toContain(response.body.shape);
});

test('GET /v3/shapes returns a shape for a valid API key and Approov token', async () => {
  const response = await request(server)
    .get('/v3/shapes')
    .set('Api-Key', apiKey)
    .set('Approov-Token', approovToken());

  expect(response.status).toBe(200);
  expect(shapes).toContain(response.body.shape);
});

test('GET /v5/shapes keeps the unsigned compatibility path when ipk is absent', async () => {
  const response = await request(server)
    .get('/v5/shapes')
    .set('Api-Key', apiKey)
    .set('Approov-Token', approovToken());

  expect(response.status).toBe(200);
  expect(shapes).toContain(response.body.shape);
  expect(response.body.status).toMatch(/without message signature/);
});

test.each([
  ['/v1/hello', 'Hello, World!'],
  ['/v1/hello/', 'Hello, World!'],
  ['/v3/hello', 'Hello, World! (healthy)'],
  ['/v5/hello', 'Hello, World! (healthy)']
])('GET %s keeps the public hello used by published quickstarts', async (path, status) => {
  const response = await request(server).get(path);

  expect(response.status).toBe(200);
  expect(response.body).toEqual({ text: 'Hello, World!', status });
});

test('GET /v1/shapes/ with a trailing slash still works', async () => {
  const response = await request(server)
    .get('/v1/shapes/')
    .set('Api-Key', apiKey);

  expect(response.status).toBe(200);
  expect(shapes).toContain(response.body.shape);
});

test('GET / serves the landing page with the quickstarts', async () => {
  const response = await request(server).get('/');

  expect(response.status).toBe(200);
  expect(response.type).toBe('text/html');
  expect(response.text).toContain('<meta name="robots" content="noindex">');
  expect(response.text).toContain('https://github.com/approov/quickstart-android-kotlin-okhttp');
  expect(response.headers['content-security-policy']).toMatch(/default-src 'none'/);
  expect(response.headers['x-content-type-options']).toBe('nosniff');
});

test('every file the landing page links is served', async () => {
  const page = (await request(server).get('/')).text;
  const paths = [...new Set([...page.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)].map(match => match[1]))];

  expect(paths.length).toBeGreaterThanOrEqual(4);
  for (const path of paths) {
    const response = await request(server).get(path);
    expect([path, response.status]).toEqual([path, 200]);
  }
});

test('GET / answers 304 when the page has not changed', async () => {
  const first = await request(server).get('/');
  const second = await request(server).get('/').set('If-None-Match', first.headers.etag);

  expect(first.headers['cache-control']).toBe('no-cache');
  expect(first.headers.etag).toBeTruthy();
  expect(second.status).toBe(304);
  expect(second.text).toBe('');
});

test.each([
  ['/assets/site.css', 'text/css'],
  ['/assets/favicon.svg', 'image/svg+xml'],
  ['/assets/app-shape.webp', 'image/webp']
])('GET %s serves the file as %s', async (path, type) => {
  const response = await request(server).get(path);

  expect(response.status).toBe(200);
  expect(response.type).toBe(type);
});

test.each([
  '/assets/missing.css',
  '/assets/..%2Fserver%2Findex.js',
  '/assets/../server/index.js',
  '/assets/',
  '/index.html'
])('GET %s serves no file', async path => {
  const response = await request(server).get(path);

  expect(response.status).toBe(404);
  expect(response.body.error.code).toBe('route_not_found');
});

test.each([
  '/robots.txt',
  '/shapes',
  '/v1/forms',
  '/v2/hello',
  '/v2/shapes',
  '/v2/forms',
  '/v3/forms',
  '/v4/hello',
  '/v4/shapes',
  '/v4/register'
])('GET %s is not exposed', async path => {
  const response = await request(server).get(path);

  expect(response.status).toBe(404);
});
