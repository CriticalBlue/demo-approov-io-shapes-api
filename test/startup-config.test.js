import crypto from 'crypto';
import { spawnSync } from 'child_process';

// Start the real server in a child process with the given environment and report how it ended.
const startServer = (overrides) => spawnSync(process.execPath, ['-e', `
  const { httpServer } = await import('./server/index.js');
  httpServer.on('listening', () => httpServer.close(() => process.exit(0)));
`, '--input-type=module'], {
  cwd: process.cwd(),
  encoding: 'utf8',
  timeout: 10000,
  env: {
    PATH: process.env.PATH,
    APPROOV_SECRET: crypto.randomBytes(32).toString('base64'),
    HTTP_PORT: '0',
    ENFORCE_HTTPS: 'false',
    ENABLE_LOGGING: 'false',
    ...overrides
  }
});

describe('startup configuration', () => {
  test('starts with valid boolean flags', () => {
    const result = startServer({ LOG_APPROOV_TOKEN: 'TRUE', TRUST_PROXY: 'false' });

    expect(result.status).toBe(0);
  });

  test('refuses to start when a boolean flag is not true or false', () => {
    const result = startServer({ LOG_CLIENT_IP: 'yes' });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("LOG_CLIENT_IP must be either 'true' or 'false'");
  });

  test('refuses an account message signing secret without its key ID', () => {
    const result = startServer({ APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET: crypto.randomBytes(64).toString('base64url') });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('APPROOV_ACCOUNT_MESSAGE_SIGNING_KEY_ID together');
  });

  test('names every invalid flag at once', () => {
    const result = startServer({ ENABLE_LOGGING: 'on', ENFORCE_HTTPS: '1' });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('ENABLE_LOGGING');
    expect(result.stderr).toContain('ENFORCE_HTTPS');
  });
});
