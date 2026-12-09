# Approov Shapes API

This server supports the Approov mobile quickstarts. It exposes these `GET` endpoints and no other application endpoints.

| Endpoint | Access control | Purpose |
|---|---|---|
| `GET /hello` | Public | Confirm the connection. |
| `GET /v1/hello`, `/v3/hello`, `/v5/hello` | Public | Confirm the connection. Kept for published quickstarts. Returns JSON. |
| `GET /v1/shapes` | API key | Return a random shape. |
| `GET /v3/shapes` | API key and Approov token | Return a random shape. |
| `GET /v5/shapes` | API key, Approov token, and conditional message signature | Return a random shape. |
| `GET /` | Public | A page that explains the API and links every quickstart. Its files are in [`public`](public). |

All other paths return `404`. The [OpenAPI file](docs/shapes-openapi.yaml) defines the public interface.

## Run the server

1. Install the locked dependencies.

   ```sh
   npm ci
   ```

2. Copy the example environment file.

   ```sh
   cp .env.example .env
   ```

3. Add the required secrets to `.env`.

4. Start the server.

   ```sh
   npm start
   ```

5. Validate the connection.

   ```sh
   curl http://localhost:8002/hello
   ```

The expected response is `Hello, World!`.

## Access control

Set `API_KEY` for the `v1`, `v3`, and `v5` endpoints. Send this value in the `Api-Key` header.

Set `APPROOV_SECRET` to the base64 Approov token secret. The server validates Approov tokens with the `HS256` algorithm.

Set `ENFORCE_APPROOV=false` only for a controlled warning-mode test. In this mode, the server accepts an invalid or missing Approov token.

The `v5` endpoint checks HTTP message signatures (RFC 9421) as the Approov service layers send them. A request can carry an `install` signature, an `account` signature, or both, as members of one `Signature` header.

- **`install` is checked.** If the token has an `ipk` claim, the request must carry a valid `install` signature, verified with that key.
- **`account` is never checked.** Account signatures are made with a secret that is private to each Approov account, and any account can call this API. An `account` signature is accepted next to a valid `install` signature, and the response says it was not checked. A request with only an `account` signature and an `ipk` token is rejected, because accepting it would skip the install check.

Every `v5` `shapes` response reports what was checked in `message_signature`:

| Field | Values |
| --- | --- |
| `install` | `valid`, or `not_required` when the token has no `ipk` |
| `account` | `not_checked` when an account signature was sent, otherwise `not_sent` |

The `status` text says the same, for example `Circle (approoved with valid install message signature, account signature not checked)`.

The `install` signature must cover `@method`, `@target-uri` (or `@path`) and the `approov-token` header, and carry `created`. `created` may differ from the server clock by up to 5 minutes, because older layers use the device clock. The server also accepts signatures sent as a quoted string (older okhttp and React Native Android layers) and a signed target URI with an explicit `:443` (Apple layers).

A request without a token is rejected. If the token header holds a fetch status such as `NO_NETWORK`, or an `Approov-Status` header is sent, the status is in the response and the log.

## Why a request was rejected

This API is for the Approov quickstarts, so every rejection explains itself. The short `status` stays as before, because the quickstart apps show it. An `error` object is added next to it:

| Field | Meaning |
| --- | --- |
| `stage` | The check that failed: `api_key`, `approov_token`, `message_signature` or `routing` |
| `code` | The cause, for example `token_expired`, `token_signature_invalid` or `signature_mismatch` |
| `reason` | The cause in words |
| `hint` | What to check next |
| `request_id` | The same as the `X-Request-ID` header and the request log line |

Some codes add details. `token_missing` adds the fetch status the SDK reported, if the app sends it (service layers do so only after `setUseApproovStatusIfNoToken(true)`), `token_expired` adds when the token expired, `signature_mismatch` adds the covered components and the signature base the server rebuilt, `signature_time` adds the created time and the server time, and `route_not_found` lists the supported endpoints.

The response only contains data the client sent, or that the server derived from it.

## See what reached the API: /anything

`/anything` and `/anything/<path>` accept any method and never reject a request for an Approov reason. Use it to see what your app really sends, for example whether the message signature headers survive the network, or which check would fail on `/v5/shapes`. The API key is optional here.

The response contains:

- the request as the server received it: `method`, `url`, `path`, `query`, `headers`, `client_ip` and `body` (with `json` when the body is JSON, and base64 when it is not text);
- `approov.api_key`, `approov.approov_token` and `approov.message_signature`: the result of each check, with the same `error` object a rejection carries;
- `approov.v5_shapes`: whether `/v5/shapes` would accept a request with these checks, and the error it would return.

The token claims are shown. When the token does not verify, `unverified_claims` shows what the app sent, read without the secret. The install signature is then still checked with that `ipk` claim, and `checked_with` says so. A signature result includes `covered_components` and `signature_base`, the base the server rebuilt, so it can be compared with what the app signed. Account signatures are reported as `not_checked`.

```bash
curl -s https://shapes.approov.io/anything/test?a=1 -H "Api-Key: <quickstart key>" -H "Approov-Token: <token>"
```

Limits:

- Headers added by the proxies in front of the API are left out: `X-Forwarded-*`, `X-Real-Ip`, `CDN-Loop`, `True-Client-IP` and Cloudflare's `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-IPCountry`, `CF-Ray`, `CF-Visitor`, `CF-EW-Via` and `CF-Worker`. `removed_proxy_headers` lists their names. Any other header the app sends, such as `CF-Access-Client-Id`, is echoed.
- Bodies over 16384 bytes get `413` with the code `body_too_large`.
- Each client IP can make 60 requests a minute (`ANYTHING_RATE_LIMIT_PER_MINUTE`). After that it gets `429` with the code `rate_limited` and a `Retry-After` header.
- Requests are logged like any other, without the response body, which repeats the request. They are never sent to Google Analytics.

## Detailed request logs for Dozzle

The server writes one structured JSON record for each request. Dozzle reads these records from the container's standard output. Successful requests use level `info`, rejected requests use `warn`, and server failures use `error`.

Example record:

```json
{"timestamp":"2026-08-17T12:00:00.000Z","level":"info","service":"shapes-api","event":"api_request","request_id":"6e91b433-a320-444d-99fb-31a61410ed39","method":"GET","endpoint":"shapes","api_version":"v3","status_code":200,"outcome":"success","duration_ms":4.27,"client_ip":"203.0.113.42","auth":{"approov_token":"valid","api_key":"valid"},"auth_checks":[{"control":"approov_token","result":"valid","reason":"valid approov token","enforced":true},{"control":"api_key","result":"valid","reason":"valid api key","enforced":true}],"request":{"method":"GET","original_url":"/v3/shapes","client_ip":"203.0.113.42","headers":{"approov-token":"[captured in approov.token]","api-key":"[redacted]"}},"approov":{"token":"full.jwt.value","claims":{"iss":"example.approov.io","sub":"approov|device|com.example.app"}},"response":{"status_code":200,"body":{"shape":"circle","status":"circle (approoved and api key valid)"}}}
```

Use these fields for basic metrics:

- `api_version` gives request counts for `v1`, `v3`, and `v5`.
- `approov_account` identifies the Approov account from the validated `iss` claim.
- `app_id` identifies the app package from the validated `sub` claim.
- `quickstart` identifies the client integration from `X-Approov-Quickstart`.
- `device_id_hash` gives a pseudonymous installation count.
- `client_ip_hash` gives a pseudonymous source count.
- `country` gives a location when a trusted proxy supplies it.
- `status_code`, `outcome`, `auth`, and `auth_checks` show each access-control decision.
- `rejection` records the stage, exact reason, and captured error for rejected requests.
- `request` records the URL, query, protocol, host, IP chain, headers, and body.
- `approov` records the complete Approov token and decoded claims when configured.
- `response` records the final status, headers, and response body.
- `duration_ms` provides API latency.

The `quickstart` field is client-supplied metadata. Do not use it as an authenticated identity.

Detailed logging is enabled by default for this demo API. It includes raw client IP addresses, user agents, the complete Approov token, decoded token claims, request headers, and response bodies. API keys, `Authorization`, cookies, proxy authorization, and response cookies remain redacted. Restrict Dozzle access and configure an appropriate log-retention period.

Set `TRACKING_HASH_SALT` to a random secret with at least 16 characters. Without this value, the server omits both pseudonymous hash fields.

Enable the Approov issuer claim to identify an account:

```sh
approov policy -setIssuer on
```

Enable the Approov subject claim to identify an app package:

```sh
approov policy -setSubject on
```

Both commands change an Approov account policy and require an administrator role.

Set `TRUST_PROXY=true` only behind a trusted reverse proxy. This repository sets it for the Traefik production service.

Set `CLIENT_COUNTRY_HEADER` only when the trusted proxy controls that header. For Cloudflare, the value is usually `CF-IPCountry`.

Example Dozzle filter:

```text
service:"shapes-api" AND event:"api_request" AND supported_endpoint:true
```

## Optional Google Analytics export

The API can send every request that has the correct API key to Google Analytics 4 through the Measurement Protocol, whatever the endpoint or the outcome. A request with the correct key is taken as quickstart use, so GA shows where developers get stuck as well as where they succeed. The key is public in the quickstarts, so anyone who reads one can add events. Requests without the correct key are not sent. At most 20 events are in flight at once; past that, events are dropped and logged as skipped. This export is disabled by default.

Set these environment variables:

```dotenv
ENABLE_GOOGLE_ANALYTICS=true
GA_MEASUREMENT_ID=G-XXXXXXXXXX
GA_API_SECRET=replace_with_a_secret
TRACKING_HASH_SALT=replace_with_a_random_secret
```

The exporter uses the European collection host by default. Set `GA_HOST=www.google-analytics.com` to use the global host.

The exporter sends the `quickstart_api_request` custom event with `endpoint`, `api_version`, `status_code` and `outcome`. Where the User-Agent states them, it adds `platform` (`android`, `ios` or `flutter`), `http_client` (for example `okhttp/4.12.0` or `Alamofire/5.9.1`), `app` (the bundle ID from Alamofire, or the app name from URLSession), `os_version` and `device_model` (Android HttpURLConnection only). OkHttp sends only its own name and version, so the Android quickstarts cannot be told apart. The log line carries the same values under `client`. A rejected request adds `rejection_stage` and `rejection_code`, the same values as in the response's `error` object, for example `approov_token` and `token_expired`. The exporter sends advertising consent as denied and never delays an API response.

Events are sent from the server, so GA cannot locate them by itself. The exporter sends the client IP as `ip_override`, which GA uses for location only. Set `GA_SEND_CLIENT_IP=false` to leave it out; events then have no location unless `CLIENT_COUNTRY_HEADER` gives a country.

Each delivery produces a correlated structured log record. Filter on `event:"analytics_delivery"`, `event:"analytics_delivery_skipped"`, or `event:"analytics_delivery_failed"`. Failure records include the error name, message, stack, HTTP status, and the provider response body when one exists, but never the GA API secret.

Google describes the Measurement Protocol as an addition to normal web or Firebase collection. A server-only integration provides partial reporting.

HubSpot is not part of the runtime integration. Its current custom-event API requires a predefined event and a CRM record identifier.

## Environment variables

| Variable | Default | Description |
|---|---:|---|
| `HTTP_PORT` | `8002` | HTTP port. |
| `HTTPS_PORT` | `8003` | Direct HTTPS port. |
| `ENFORCE_HTTPS` | `false` | Redirect HTTP requests to HTTPS. |
| `HTTPS_MODE` | `direct` | Use `direct` or `x-forwarded-proto`. |
| `API_KEY` | Demo value | API key for protected endpoints. |
| `APPROOV_SECRET` | None, required | Base64 secret for Approov token validation. Must decode to at least 32 bytes, or the server does not start. |
| `ENFORCE_APPROOV` | `true` | Reject invalid Approov tokens. |
| `ANYTHING_RATE_LIMIT_PER_MINUTE` | `60` | Requests to `/anything` allowed per client IP each minute. |
| `ALLOW_DEBUG_TOKENS` | `false` | Accept JSON claim objects for local tests. |
| `ENABLE_LOGGING` | `true` | Write structured request logs. |
| `ENABLE_DEBUG_LOGGING` | `false` | Write extra debug logs. |
| `TRUST_PROXY` | `false` | Trust proxy forwarding headers. |
| `TRACKING_HASH_SALT` | Empty | Secret for pseudonymous identifiers. |
| `LOG_CLIENT_IP` | `true` | Include client, proxy-chain, and socket IP addresses. |
| `LOG_USER_AGENT` | `true` | Include raw user-agent values. |
| `LOG_APPROOV_TOKEN` | `true` | Include the complete Approov token and decoded claims. |
| `LOG_REQUEST_HEADERS` | `true` | Include request headers, with API keys and unrelated credentials redacted. |
| `LOG_REQUEST_BODY` | `true` | Include parsed or raw request bodies when available. |
| `LOG_RESPONSE_BODY` | `true` | Include the final response body. |
| `CLIENT_COUNTRY_HEADER` | Empty | Trusted proxy country header. |
| `ENABLE_GOOGLE_ANALYTICS` | `false` | Send GA4 events. |
| `GA_MEASUREMENT_ID` | Empty | GA4 stream measurement ID. |
| `GA_API_SECRET` | Empty | GA4 Measurement Protocol secret. |
| `GA_HOST` | `region1.google-analytics.com` | GA4 collection host. |
| `GA_SEND_CLIENT_IP` | `true` | Send the client IP to GA as `ip_override`, for location. |

## Tests

Run the complete test suite:

```sh
npm test
```

The suite validates the four-endpoint boundary, access control, HTTPS redirects, structured tracking, and `v5` message signatures.

## Docker Compose

The `dev` service publishes the API on localhost. The `node` service connects to the external `traefik` network.

Create `.env` before you run Docker Compose. Do not commit secrets from this file.

```sh
docker compose up --build dev
```

## References

- [Approov token claims and policy configuration](https://approov.io/docs/latest/approov-usage-documentation/)
- [Google Analytics Measurement Protocol](https://developers.google.com/analytics/devguides/collection/protocol/ga4)
- [HubSpot custom event occurrences](https://developers.hubspot.com/docs/api-reference/latest/events/send-event-data/guide)
