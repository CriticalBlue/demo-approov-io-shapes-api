// shapes api server utilities

const readBooleanEnv = (name, defaultValue) => {
  const value = process.env[name];
  if (value === undefined) {
    return defaultValue;
  }

  switch (value.trim().toLowerCase()) {
    case 'true':
      return true;
    case 'false':
      return false;
    default:
      throw new Error(`${name} must be either 'true' or 'false'`);
  }
};

// Every boolean flag the server reads. They are read again on each request, so a bad value would fail every
// request, /hello included. Check them all once at startup instead.
const BOOLEAN_FLAGS = [
  'ALLOW_DEBUG_TOKENS',
  'ENABLE_DEBUG_LOGGING',
  'ENABLE_GOOGLE_ANALYTICS',
  'ENABLE_LOGGING',
  'ENFORCE_APPROOV',
  'ENFORCE_HTTPS',
  'GA_SEND_CLIENT_IP',
  'LOG_APPROOV_TOKEN',
  'LOG_CLIENT_IP',
  'LOG_REQUEST_BODY',
  'LOG_REQUEST_HEADERS',
  'LOG_RESPONSE_BODY',
  'LOG_USER_AGENT',
  'TRUST_PROXY'
];

const assertBooleanFlags = () => {
  const problems = [];
  for (const name of BOOLEAN_FLAGS) {
    try {
      readBooleanEnv(name, false);
    } catch (error) {
      problems.push(error.message);
    }
  }
  if (problems.length) {
    throw new Error(problems.join('; '));
  }
};

// debugging

const debug = (message) => {
  if (!readBooleanEnv('ENABLE_DEBUG_LOGGING', false)) {
    return;
  }

  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    level: 'debug',
    service: 'shapes-api',
    event: 'debug',
    message: String(message)
  }));
};

export { assertBooleanFlags, debug, readBooleanEnv };
