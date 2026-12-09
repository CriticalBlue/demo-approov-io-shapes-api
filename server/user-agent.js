// shapes api server - what the User-Agent says about the client
//
// The quickstart apps send no header that names them, but their HTTP stacks send a User-Agent:
//   OkHttp (Android):            okhttp/4.12.0
//   HttpURLConnection (Android): Dalvik/2.1.0 (Linux; U; Android 14; Pixel 7 Build/UQ1A.240205.002)
//   Alamofire (iOS):             ShapesApp/1.0 (swift-alamofire.shapes.approov.io; build:1; iOS 17.2.0) Alamofire/5.9.1
//   URLSession (iOS):            ShapesApp/1 CFNetwork/1490.0.4 Darwin/23.2.0
//   Flutter:                     Dart/3.4 (dart:io)
// Each field is set only when the User-Agent states it, so nothing here is a guess.

const MAX_LENGTH = 100;

// Keeps a value GA can store: printable, without control characters, at most 100 characters.
const clean = (value) => {
  if (typeof value !== 'string') {
    return undefined;
  }
  const text = value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_LENGTH);
  return text || undefined;
};

const product = (userAgent, name) => userAgent.match(new RegExp(`\\b${name}/([0-9][0-9A-Za-z._-]*)`, 'i'));

// The HTTP client that sent the request, with its version, for example okhttp/4.12.0.
const httpClient = (userAgent) => {
  for (const name of ['Alamofire', 'okhttp', 'Dalvik', 'Dart', 'CFNetwork']) {
    const match = product(userAgent, name);
    if (match) {
      return `${name}/${match[1]}`;
    }
  }
  return userAgent.match(/^([A-Za-z][A-Za-z0-9._-]*\/[0-9][0-9A-Za-z._-]*)/)?.[1];
};

const platform = (userAgent) => {
  if (/\bAlamofire\/|CFNetwork\/|Darwin\/|\biOS \d|\biPadOS \d/.test(userAgent)) {
    return 'ios';
  }
  if (/\bokhttp\/|\bDalvik\/|\bAndroid \d/i.test(userAgent)) {
    return 'android';
  }
  if (/\bDart\//.test(userAgent)) {
    return 'flutter';
  }
  return undefined;
};

// The app's bundle ID (Alamofire) or name (URLSession), when the User-Agent carries it.
const app = (userAgent) => {
  const alamofire = userAgent.match(/^[^/\s]+\/[^\s]+ \(([^;)]+);/);
  if (alamofire && /\bAlamofire\//.test(userAgent)) {
    return alamofire[1];
  }
  const urlSession = userAgent.match(/^([^/\s]+)\/[^\s]+ CFNetwork\//);
  return urlSession ? decodeURIComponent(urlSession[1]) : undefined;
};

const osVersion = (userAgent) =>
  userAgent.match(/\b(iOS|iPadOS) (\d+(?:\.\d+)*)/)?.slice(1).join(' ') ||
  userAgent.match(/\bAndroid (\d+(?:\.\d+)*)/)?.[0];

// Dalvik puts the device model between the Android version and "Build/".
const deviceModel = (userAgent) => userAgent.match(/\bAndroid [\d.]+; ([^;)]+?) Build\//)?.[1];

// return: { platform, http_client, app, os_version, device_model }, each only when the User-Agent states it
const describeClient = (userAgent) => {
  if (typeof userAgent !== 'string' || !userAgent.trim()) {
    return {};
  }
  const value = userAgent.slice(0, 1000);
  let appName;
  try {
    appName = app(value);
  } catch {
    appName = undefined;
  }
  return Object.fromEntries(Object.entries({
    platform: platform(value),
    http_client: clean(httpClient(value)),
    app: clean(appName),
    os_version: clean(osVersion(value)),
    device_model: clean(deviceModel(value))
  }).filter(([, entry]) => entry !== undefined));
};

export { describeClient };
