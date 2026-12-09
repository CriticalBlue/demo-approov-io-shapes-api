import { jest } from '@jest/globals';
import {
  buildUsageEvent,
  sendGoogleAnalyticsEvent,
  trackingHash,
  usageTracking
} from '../server/observability.js';

const trackedEnvironmentVariables = [
  'CLIENT_COUNTRY_HEADER',
  'ENABLE_LOGGING',
  'ENABLE_GOOGLE_ANALYTICS',
  'GA_API_SECRET',
  'GA_HOST',
  'GA_MEASUREMENT_ID',
  'GA_SEND_CLIENT_IP',
  'API_KEY',
  'LOG_APPROOV_TOKEN',
  'LOG_CLIENT_IP',
  'LOG_REQUEST_BODY',
  'LOG_REQUEST_HEADERS',
  'LOG_RESPONSE_BODY',
  'LOG_USER_AGENT',
  'TRACKING_HASH_SALT',
  'TRUST_PROXY'
];

afterEach(() => {
  for (const name of trackedEnvironmentVariables) {
    delete process.env[name];
  }
});

const context = () => {
  const headers = {
    'api-key': 'must-not-be-logged',
    'approov-token': 'full.approov.token.value',
    'cf-ipcountry': 'GB',
    'user-agent': 'Quickstart/Test',
    'x-approov-quickstart': 'ios-urlsession'
  };

  return {
    method: 'GET',
    originalUrl: '/v5/shapes?source=test',
    url: '/v5/shapes?source=test',
    path: '/v5/shapes',
    query: { source: 'test' },
    protocol: 'https',
    host: 'shapes.approov.io',
    status: 200,
    message: 'OK',
    body: { shape: 'circle', status: 'accepted' },
    ip: '203.0.113.42',
    ips: ['203.0.113.42', '10.0.0.2'],
    headers,
    get: name => headers[name.toLowerCase()] || '',
    set: jest.fn(),
    req: { socket: { remoteAddress: '10.0.0.2' } },
    request: {},
    response: { headers: { 'content-type': 'application/json' } },
    state: {
      requestId: 'test-request',
      auth: {
        api_key: 'valid',
        approov_token: 'valid',
        message_signature: 'not_required'
      },
      authChecks: [
        { control: 'approov_token', result: 'valid', reason: 'valid approov token', enforced: true }
      ],
      approovClaims: {
        iss: 'customer.approov.io',
        aud: 'shapes.approov.io',
        did: 'raw-device-id',
        ip: '203.0.113.42',
        sub: 'approov|raw-device-id|com.example.quickstart'
      }
    }
  };
};

test('can omit raw request identity and credential data', () => {
  process.env.TRACKING_HASH_SALT = 'a-secret-pepper-that-is-long-enough';
  process.env.TRUST_PROXY = 'true';
  process.env.CLIENT_COUNTRY_HEADER = 'CF-IPCountry';
  process.env.LOG_APPROOV_TOKEN = 'false';
  process.env.LOG_CLIENT_IP = 'false';
  process.env.LOG_REQUEST_HEADERS = 'false';
  process.env.LOG_USER_AGENT = 'false';

  const event = buildUsageEvent(context(), 12.345);
  const serialized = JSON.stringify(event);

  expect(event).toMatchObject({
    event: 'api_request',
    endpoint: 'shapes',
    api_version: 'v5',
    supported_endpoint: true,
    approov_account: 'customer.approov.io',
    app_id: 'com.example.quickstart',
    country: 'GB',
    quickstart: 'ios-urlsession',
    token_ip_matches_request: true
  });
  expect(event.device_id_hash).toHaveLength(32);
  expect(event.client_ip_hash).toHaveLength(32);
  expect(serialized).not.toContain('raw-device-id');
  expect(serialized).not.toContain('full.approov.token.value');
  expect(serialized).not.toContain('203.0.113.42');
});

test('builds a detailed request, rejection, Approov, and response record by default', () => {
  const ctx = context();
  ctx.status = 400;
  ctx.message = 'Bad Request';
  ctx.body = { status: 'invalid approov token' };
  ctx.state.auth.approov_token = 'invalid';
  ctx.state.auth_failure = 'invalid approov token';
  ctx.state.rejectionStage = 'approov_token';

  const event = buildUsageEvent(ctx, 4.5);

  expect(event).toMatchObject({
    client_ip: '203.0.113.42',
    user_agent: 'Quickstart/Test',
    outcome: 'rejected',
    rejection: {
      stage: 'approov_token',
      reason: 'invalid approov token'
    },
    request: {
      original_url: '/v5/shapes?source=test',
      query: { source: 'test' },
      client_ip: '203.0.113.42',
      proxy_ips: ['203.0.113.42', '10.0.0.2'],
      socket_ip: '10.0.0.2',
      headers: {
        'api-key': '[redacted]',
        'approov-token': '[captured in approov.token]'
      }
    },
    approov: {
      token: 'full.approov.token.value',
      claims: { did: 'raw-device-id' }
    },
    response: {
      status_code: 400,
      body: { status: 'invalid approov token' }
    }
  });
});

test('omits stable identifiers when the tracking salt is not configured', () => {
  const event = buildUsageEvent(context(), 1);

  expect(event.device_id_hash).toBeUndefined();
  expect(event.client_ip_hash).toBeUndefined();
  expect(trackingHash('anything')).toBeUndefined();
});

test('sends a non-advertising GA4 event when explicitly configured', async () => {
  process.env.ENABLE_GOOGLE_ANALYTICS = 'true';
  process.env.GA_MEASUREMENT_ID = 'G-ABC123';
  process.env.GA_API_SECRET = 'analytics-secret';
  const fetchImplementation = jest.fn().mockResolvedValue({ ok: true, status: 204 });
  const usageEvent = {
    endpoint: 'shapes',
    api_version: 'v3',
    status_code: 200,
    outcome: 'success',
    duration_ms: 7,
    device_id_hash: '1234567890abcdef1234567890abcdef',
    approov_account: 'customer.approov.io'
  };

  await expect(sendGoogleAnalyticsEvent(usageEvent, fetchImplementation)).resolves.toEqual({
    sent: true,
    status_code: 204
  });
  expect(fetchImplementation).toHaveBeenCalledTimes(1);

  const [url, options] = fetchImplementation.mock.calls[0];
  const body = JSON.parse(options.body);
  expect(url).toContain('region1.google-analytics.com/mp/collect');
  expect(body.consent).toEqual({ ad_user_data: 'DENIED', ad_personalization: 'DENIED' });
  expect(body.events[0]).toMatchObject({
    name: 'quickstart_api_request',
    params: { api_version: 'v3', approov_account: 'customer.approov.io' }
  });
});

test('preserves Google Analytics HTTP error details for structured failure logs', async () => {
  process.env.ENABLE_GOOGLE_ANALYTICS = 'true';
  process.env.GA_MEASUREMENT_ID = 'G-ABC123';
  process.env.GA_API_SECRET = 'analytics-secret';
  const fetchImplementation = jest.fn().mockResolvedValue({
    ok: false,
    status: 503,
    text: jest.fn().mockResolvedValue('temporarily unavailable')
  });
  const usageEvent = {
    endpoint: 'shapes',
    api_version: 'v3',
    duration_ms: 7,
    client_ip_hash: '1234567890abcdef1234567890abcdef'
  };

  await expect(sendGoogleAnalyticsEvent(usageEvent, fetchImplementation)).rejects.toMatchObject({
    message: 'Google Analytics returned HTTP 503',
    analytics: {
      status_code: 503,
      response_body: 'temporarily unavailable'
    }
  });
});

test('writes a correlated structured log when Google Analytics delivery fails', async () => {
  process.env.ENABLE_GOOGLE_ANALYTICS = 'true';
  process.env.GA_MEASUREMENT_ID = 'G-ABC123';
  process.env.GA_API_SECRET = 'analytics-secret';
  process.env.TRACKING_HASH_SALT = 'a-secret-pepper-that-is-long-enough';
  process.env.API_KEY = 'must-not-be-logged';
  const fetchSpy = jest.spyOn(globalThis, 'fetch').mockRejectedValue(
    new Error('network unavailable for api_secret=analytics-secret')
  );
  const consoleLogSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
  const consoleErrorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
  const ctx = context();

  try {
    await usageTracking()(ctx, async () => {});
    await new Promise(resolve => setImmediate(resolve));

    const requestEntry = consoleLogSpy.mock.calls
      .map(([line]) => JSON.parse(line))
      .find(entry => entry.event === 'api_request');
    const failureEntry = consoleErrorSpy.mock.calls
      .map(([line]) => JSON.parse(line))
      .find(entry => entry.event === 'analytics_delivery_failed');

    expect(failureEntry).toMatchObject({
      request_id: requestEntry.request_id,
      provider: 'google_analytics',
      outcome: 'failed',
      error_name: 'Error',
      error_message: 'network unavailable for api_secret=[redacted]'
    });
    expect(JSON.stringify(failureEntry)).not.toContain('analytics-secret');
  } finally {
    fetchSpy.mockRestore();
    consoleLogSpy.mockRestore();
    consoleErrorSpy.mockRestore();
  }
});

test('does not call GA when analytics is disabled', async () => {
  const fetchImplementation = jest.fn();

  await expect(sendGoogleAnalyticsEvent({}, fetchImplementation)).resolves.toEqual({
    sent: false,
    reason: 'disabled'
  });
  expect(fetchImplementation).not.toHaveBeenCalled();
});

describe('which requests reach Google Analytics', () => {
  // context() sends this API key.
  const configureAnalytics = () => {
    process.env.ENABLE_GOOGLE_ANALYTICS = 'true';
    process.env.GA_MEASUREMENT_ID = 'G-ABC123';
    process.env.GA_API_SECRET = 'analytics-secret';
    process.env.TRACKING_HASH_SALT = 'a-secret-pepper-that-is-long-enough';
    process.env.ENABLE_LOGGING = 'false';
    process.env.API_KEY = 'must-not-be-logged';
  };

  // Runs the request through the tracking middleware and returns the GA payloads it sent.
  const track = async ctx => {
    const fetchSpy = jest.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, status: 204 });
    try {
      await usageTracking()(ctx, async () => {});
      await new Promise(resolve => setImmediate(resolve));
      return fetchSpy.mock.calls.map(([, init]) => JSON.parse(init.body));
    } finally {
      fetchSpy.mockRestore();
    }
  };

  const at = (path, extra = {}) => ({ ...context(), originalUrl: path, url: path, path, query: {}, ...extra });

  test('sends an event for a successful shapes request, with the client IP for location', async () => {
    configureAnalytics();
    const [payload] = await track(context());

    expect(payload.ip_override).toBe('203.0.113.42');
    expect(payload.events[0].params).toMatchObject({ endpoint: 'shapes', outcome: 'success' });
    expect(payload.events[0].params.rejection_code).toBeUndefined();
    expect(JSON.stringify(payload.events[0].params)).not.toContain('203.0.113.42');
  });

  test('sends a rejected request with the correct API key, with the rejection stage and code', async () => {
    configureAnalytics();
    const ctx = {
      ...context(),
      status: 400,
      body: { status: 'invalid approov token', error: { stage: 'approov_token', code: 'token_expired' } },
      state: { ...context().state, rejectionStage: 'approov_token', auth_failure: 'invalid approov token' }
    };
    const [payload] = await track(ctx);

    expect(payload.events[0].params).toMatchObject({
      outcome: 'rejected',
      status_code: 400,
      rejection_stage: 'approov_token',
      rejection_code: 'token_expired'
    });
  });

  test('sends any endpoint called with the correct API key, an unknown one included', async () => {
    configureAnalytics();
    const unknown = at('/v1/forms', { status: 404, body: { status: 'route not found', error: { code: 'route_not_found' } } });

    await expect(track(at('/v1/hello'))).resolves.toHaveLength(1);
    await expect(track(at('/anything'))).resolves.toHaveLength(1);
    const [payload] = await track(unknown);
    expect(payload.events[0].params).toMatchObject({ endpoint: 'unmatched', rejection_stage: 'routing', rejection_code: 'route_not_found' });
  });

  test('sends nothing without the correct API key', async () => {
    configureAnalytics();
    const headers = { ...context().headers, 'api-key': 'wrong' };
    const wrongKey = { ...context(), headers, get: name => headers[name.toLowerCase()] || '' };
    const noKeyHeaders = { ...context().headers };
    delete noKeyHeaders['api-key'];
    const noKey = { ...at('/hello'), headers: noKeyHeaders, get: name => noKeyHeaders[name.toLowerCase()] || '' };

    await expect(track(wrongKey)).resolves.toHaveLength(0);
    await expect(track(noKey)).resolves.toHaveLength(0);
  });

  test('sends what the User-Agent says about the client, and nothing it does not say', async () => {
    configureAnalytics();
    const withAgent = agent => {
      const headers = { ...context().headers, 'user-agent': agent };
      return { ...context(), headers, get: name => headers[name.toLowerCase()] || '' };
    };
    const [ios] = await track(withAgent('ShapesApp/1.0 (swift-moya.shapes.approov.io; build:1; iOS 17.2.0) Alamofire/5.9.1'));
    const [android] = await track(withAgent('okhttp/4.12.0'));

    expect(ios.events[0].params).toMatchObject({
      platform: 'ios', http_client: 'Alamofire/5.9.1', app: 'swift-moya.shapes.approov.io', os_version: 'iOS 17.2.0'
    });
    expect(android.events[0].params).toMatchObject({ platform: 'android', http_client: 'okhttp/4.12.0' });
    expect(android.events[0].params).not.toHaveProperty('app');
    expect(android.events[0].params).not.toHaveProperty('device_model');
  });

  test('sends an IPv4-mapped client IP as IPv4', async () => {
    configureAnalytics();
    const [payload] = await track({ ...context(), ip: '::ffff:198.51.100.7' });

    expect(payload.ip_override).toBe('198.51.100.7');
  });

  test('leaves the client IP out when GA_SEND_CLIENT_IP is false', async () => {
    configureAnalytics();
    process.env.GA_SEND_CLIENT_IP = 'false';
    const [payload] = await track(context());

    expect(payload.ip_override).toBeUndefined();
  });

  test('caps the number of events in flight', async () => {
    configureAnalytics();
    const pending = [];
    const fetchImplementation = jest.fn(() => new Promise(resolve => pending.push(resolve)));
    const usageEvent = { endpoint: 'shapes', api_version: 'v3', outcome: 'success', device_id_hash: '1234567890abcdef1234567890abcdef' };

    const sends = Array.from({ length: 25 }, () => sendGoogleAnalyticsEvent(usageEvent, fetchImplementation));
    pending.forEach(resolve => resolve({ ok: true, status: 204 }));
    const results = await Promise.all(sends);

    expect(fetchImplementation).toHaveBeenCalledTimes(20);
    expect(results.filter(result => result.reason === 'too_many_in_flight')).toHaveLength(5);

    // the slots are free again once the sends finish
    await expect(sendGoogleAnalyticsEvent(usageEvent, jest.fn().mockResolvedValue({ ok: true, status: 204 })))
      .resolves.toEqual({ sent: true, status_code: 204 });
  });
});

describe('log line size', () => {
  const oversized = 'x'.repeat(15000);

  test('logs normal headers and the full token unchanged', () => {
    const event = buildUsageEvent(context(), 5);

    expect(event.approov.token).toBe('full.approov.token.value');
    expect(event.request.headers['user-agent']).toBe('Quickstart/Test');
    expect(event.client_ip).toBe('203.0.113.42');
  });

  test('truncates an oversized header value', () => {
    const ctx = context();
    ctx.headers['x-padding'] = oversized;

    const value = buildUsageEvent(ctx, 5).request.headers['x-padding'];

    expect(value.length).toBeLessThan(2100);
    expect(value).toMatch(/\[truncated 12952 characters\]$/);
  });

  test('truncates an oversized Approov token', () => {
    const ctx = context();
    ctx.headers['approov-token'] = oversized;

    const token = buildUsageEvent(ctx, 5).approov.token;

    expect(token.length).toBeLessThan(4200);
    expect(token).toMatch(/\[truncated 10904 characters\]$/);
  });

  test('keeps a request with many large headers to a bounded log line', () => {
    const ctx = context();
    for (let i = 0; i < 10; i += 1) {
      ctx.headers[`x-padding-${i}`] = oversized;
    }
    ctx.query = { q: oversized };

    expect(JSON.stringify(buildUsageEvent(ctx, 5)).length).toBeLessThan(40000);
  });
});

describe('endpoint names', () => {
  test.each([
    ['/v5/shapes/', 'shapes', 'v5'],
    ['/v1/hello/', 'hello', 'v1'],
    ['/hello/', 'hello', 'health'],
    ['/v3/shapes', 'shapes', 'v3']
  ])('names %s as a supported endpoint, as the quickstarts call it', (path, endpoint, apiVersion) => {
    const ctx = { ...context(), path, originalUrl: path, url: path };

    expect(buildUsageEvent(ctx, 5)).toMatchObject({ endpoint, api_version: apiVersion, supported_endpoint: true });
  });

  test.each(['/anything', '/anything/', '/anything/some/path'])('names %s as the anything endpoint', path => {
    const ctx = { ...context(), method: 'POST', path, originalUrl: path, url: path };

    expect(buildUsageEvent(ctx, 5)).toMatchObject({ endpoint: 'anything', api_version: 'debug', supported_endpoint: true });
  });

  test('logs the /anything request body but not the response, which repeats the request', () => {
    const ctx = {
      ...context(), method: 'POST', path: '/anything', originalUrl: '/anything', url: '/anything',
      request: { rawBody: Buffer.from('{"a":1}') }, body: { method: 'POST', body: '{"a":1}' }
    };
    const event = buildUsageEvent(ctx, 5);

    expect(event.request.body).toBe('{"a":1}');
    expect(event.response.body).toBeUndefined();
  });

  test('logs the response body of a refused /anything request', () => {
    const ctx = {
      ...context(), path: '/anything', originalUrl: '/anything', url: '/anything', status: 429,
      body: { status: 'too many requests', error: { code: 'rate_limited' } }
    };

    expect(buildUsageEvent(ctx, 5).response.body).toMatchObject({ error: { code: 'rate_limited' } });
  });

  test.each(['/', '/assets/site.css'])('names %s as the landing page and does not log its response body', path => {
    const ctx = { ...context(), path, originalUrl: path, url: path, body: Buffer.from('<!DOCTYPE html>') };
    const event = buildUsageEvent(ctx, 5);

    expect(event).toMatchObject({ endpoint: 'landing', api_version: 'web', supported_endpoint: true });
    expect(event.response.body).toBeUndefined();
  });

  test('keeps /anythingelse unmatched', () => {
    const ctx = { ...context(), path: '/anythingelse', originalUrl: '/anythingelse', url: '/anythingelse' };

    expect(buildUsageEvent(ctx, 5)).toMatchObject({ endpoint: 'unmatched', supported_endpoint: false });
  });

  test('keeps an unknown path unmatched', () => {
    const ctx = { ...context(), path: '/v4/shapes/', originalUrl: '/v4/shapes/', url: '/v4/shapes/' };

    expect(buildUsageEvent(ctx, 5)).toMatchObject({ endpoint: 'unmatched', supported_endpoint: false });
  });
});
