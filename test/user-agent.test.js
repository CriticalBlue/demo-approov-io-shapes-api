import { describeClient } from '../server/user-agent.js';

// Each field is set only when the User-Agent states it.
describe('describeClient', () => {
  test.each([
    ['OkHttp, as the Android quickstarts send it', 'okhttp/4.12.0',
      { platform: 'android', http_client: 'okhttp/4.12.0' }],
    ['HttpURLConnection on Android, with the device model', 'Dalvik/2.1.0 (Linux; U; Android 14; Pixel 7 Build/UQ1A.240205.002)',
      { platform: 'android', http_client: 'Dalvik/2.1.0', os_version: 'Android 14', device_model: 'Pixel 7' }],
    ['Alamofire, with the bundle ID and iOS version',
      'ShapesApp/1.0 (swift-alamofire.shapes.approov.io; build:1; iOS 17.2.0) Alamofire/5.9.1',
      { platform: 'ios', http_client: 'Alamofire/5.9.1', app: 'swift-alamofire.shapes.approov.io', os_version: 'iOS 17.2.0' }],
    ['URLSession, with the app name', 'Shapes%20App/1 CFNetwork/1490.0.4 Darwin/23.2.0',
      { platform: 'ios', http_client: 'CFNetwork/1490.0.4', app: 'Shapes App' }],
    ['Flutter', 'Dart/3.4 (dart:io)',
      { platform: 'flutter', http_client: 'Dart/3.4' }],
    ['curl', 'curl/8.7.1',
      { http_client: 'curl/8.7.1' }]
  ])('%s', (_name, userAgent, expected) => {
    expect(describeClient(userAgent)).toEqual(expected);
  });

  test('returns nothing for a missing or empty User-Agent', () => {
    expect(describeClient(undefined)).toEqual({});
    expect(describeClient('   ')).toEqual({});
  });

  test('keeps values within the GA limit of 100 characters', () => {
    const client = describeClient(`${'a'.repeat(150)}/1 CFNetwork/1490 Darwin/23`);

    expect(client.app).toHaveLength(100);
  });

  test('survives a malformed percent-encoded app name', () => {
    expect(describeClient('Bad%E0%A4%A/1 CFNetwork/1490 Darwin/23')).toEqual({ platform: 'ios', http_client: 'CFNetwork/1490' });
  });
});
