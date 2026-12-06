# Mock platform

**Audience:** engineers testing a product's Ever Platform modules in continuous integration, without an Ever Platform account and without any outbound connection.

`ever-mock-platform` answers every outbound call of the Ever Platform modules (every row of `docs/outbound-calls.md`) with the statuses, problem codes and response shapes of the Ever Platform API contract in `contracts/`. It signs with TEST keys derived from public seeds, records every call it receives, and has controls under `/__mock/*` that stand in for what an organization does in app.ever.co. It holds its state in memory and makes no outbound request.

---

## 1. Run it

```sh
# from this repository
node tools/mock-platform/bin/ever-mock-platform.mjs --port 8080

# from a product, through the dev-only tools package
pnpm exec ever-mock-platform --port 8080 --record artifacts/requests.jsonl

# as a container (built from tools/mock-platform; https on 8443 too, for the Ever ID issuer)
docker build -t ever-mock-platform:local tools/mock-platform
docker run --rm -p 8080:8080 ever-mock-platform:local
```

| Option | Default | Meaning |
|---|---|---|
| `--port` | `8080` (or `PORT`) | listening port |
| `--host` | `0.0.0.0` (or `HOST`) | listening address |
| `--config <file>` | none | configuration file (see *Configuration* below); `EVER_MOCK_CONFIG_JSON` passes the same JSON through the environment |
| `--record <file.jsonl>` | none | appends one line per call received |
| `--state-out <file.json>` | none | writes the state on exit (`SIGTERM`, `SIGINT`) |
| `--fixed-clock` | off | keeps the deterministic clock instead of real time |
| `--tls-port` | none (or `TLS_PORT`; `8443` in the image) | serves the same mock over https too, where its Ever ID issuer is (see *The Ever ID issuer*) |
| `--ever-id-issuer <url>` | the mock's own address with `/idp` (or `EVER_ID_ISSUER`) | the Ever ID issuer it serves; `ever_id.issuer` in the configuration names it too |

The clock follows real time from start, so a product signs assertions with its own clock. A configuration with a `clock` entry, or `--fixed-clock`, keeps the deterministic clock the SDK's own tests use (`2026-11-02T10:00:00Z` until `POST /__mock/clock` moves it).

### 1.1 The address and the issuer

The mock serves the Ever Platform API over plain HTTP (with `--tls-port`, over https too), and its
documents name the issuer `https://mock-platform.test` (`MOCK_ISSUER` in `ever-mock-platform/keys`).
That issuer of signed documents is not the Ever ID issuer people sign in at (see *The Ever ID
issuer*). Ever Platform's documents always name an https
issuer, and the entitlement schema accepts no other, so a mock that named an `http://` issuer would
sign documents no verifier accepts. `.test` is a reserved name that never resolves, and nothing
connects to the issuer: it is only the name the documents carry. The offline fixtures and the TEST
root in `contracts/fixtures/keys/roots.json` name the same issuer. Another issuer can be configured
(`issuer`, below), but it must be `https://` for the documents to verify; the command warns when it
is not.

A product reaches the mock with three settings, all honoured by the SDK only when the base URL is a
local address (loopback, a private IPv4 range or `*.localhost`; see `docs/entitlements.md`):

| Setting | Value | Why |
|---|---|---|
| base URL (`EVER_PLATFORM_API_URL`) | the mock's local address, such as `http://127.0.0.1:8080` | the SDK refuses plain http to any other host, a bare Compose name such as `mock-platform` included |
| issuer (the client's `issuer` option; `EVER_PLATFORM_ISSUER` in the products) | `https://mock-platform.test` | the documents name it; without the option the SDK expects the base URL's own origin (`issuer_mismatch`) |
| TEST root (`EVER_PLATFORM_ROOT_KEYS_FILE`) | `{"keys": [testRootEntry()]}` | the SDK pins no TEST root; `testRootEntry(issuer = MOCK_ISSUER)` is the root for the mock's issuer |

```ts
import { createEverPlatformClient } from '@ever-co/connect-sdk';
import { MOCK_ISSUER } from '@ever-co/connect-tools/mock-platform/keys';

const client = createEverPlatformClient({
  baseUrl: 'http://127.0.0.1:8080',
  issuer: MOCK_ISSUER, // honoured for a local base URL only
  userAgentProduct: { product: 'gauzy', version: '96.2.1' },
  signer,
  registryInstanceId,
  env: { EVER_PLATFORM_ROOT_KEYS_FILE: rootsFile }, // {"keys": [testRootEntry()]}
});
```

In Rust, set `ClientOptions::issuer` to `Some("https://mock-platform.test".into())` the same way.

In Compose, next to the product, the mock can share the product's namespace, so the product reaches
it on its own loopback (set `PORT` on the mock when the product already listens on 8080):

```yaml
services:
  api:
    environment:
      EVER_PLATFORM_API_URL: http://127.0.0.1:8080
      EVER_PLATFORM_ISSUER: https://mock-platform.test
      EVER_STATS_API_URL: http://127.0.0.1:8080
      EVER_CONNECT_ENABLED: "true"
      EVER_CONNECT_CODE: EVC-TEST-0000-0001
      EVER_PLATFORM_ROOT_KEYS_FILE: /ever-audit/roots.json
  mock-platform:
    build: ./node_modules/@ever-co/connect-tools/dist/mock-platform
    network_mode: service:api
    environment:
      EVER_MOCK_CONFIG_JSON: '{"integrations":{"enabled":["stats_link"]}}'
```

A fixed address on a private subnet works the same way (Compose `ipv4_address`); the egress audit
gives the mock one (`tools/egress-audit/README.md`).

### 1.2 The Ever ID issuer

The mock is also the Ever ID issuer of the sign-in clients it hands out (row 14,
`GET /v1/instances/me/oidc-client`): the ready client names `issuer`, `client_id` and
`client_secret`, and a product signs a configured person in through it with OpenID Connect, as on
Ever Platform, without anything outside the mock. With it, a product makes the calls that follow a
sign-in: the person link (row 19) and the identity resolution (row 22).

**Where it is.** The issuer is the mock's own address with `/idp`, which the ready client names and
`GET /__mock/state` shows (`ever_id.issuer`; the command prints it at start):

- listening with TLS (`--tls-port`; the image listens on 8443): `https://<address>:<tls port>/idp`.
  On every address (`0.0.0.0`) the address is the machine's first private IPv4 address other
  machines reach (in a container, its own address), else `127.0.0.1`;
- otherwise: `http://127.0.0.1:<port>/idp`. A product's OpenID Connect client takes a plain-http
  issuer on its own machine only (Ever Gauzy refuses any other), so plain http suits a product
  that shares the mock's machine or namespace.

`ever_id.issuer` in the configuration (or `--ever-id-issuer`, `EVER_ID_ISSUER`) names another one,
such as `https://localhost:8443/idp` for a container reached through a published port. Its path
prefixes the endpoints, which every listener serves whatever host a request names.

**TLS.** The https listener's certificate is made at start under the TEST CA, for `localhost`,
`mock-platform`, the machine's name and addresses, and the configured issuer's host, those the CA
may sign for. The TEST CA is an ECDSA P-256 key derived from a public seed, like the other TEST
keys, and its certificate is fixed: `testCaPem()` from `@ever-co/connect-tools/mock-platform/tls`
(`ever-mock-platform/tls` in this repository), or `GET /__mock/tls/ca` from a running mock. A Node
product trusts it with `NODE_EXTRA_CA_CERTS=<file>`; the egress audit puts it beside the TEST root
file (`/ever-audit/mock-platform-ca.pem`) and in its driver.

Trust it in tests only. Anyone can sign with its key, so its certificate carries critical name
constraints: it signs for `localhost`, `mock-platform` and `test` and their subdomains, and for
`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1` and `fc00::/7`
(`TEST_CA_PERMITS`); a client that checks them (Node and OpenSSL, browsers, Windows) refuses a
certificate under it for any other name or address. The machine's hostname and other addresses are
left out of the mock's certificate, and `listenTls` refuses an https issuer on a host the CA may not
sign for: serve such an issuer behind your own TLS, without `--tls-port`.

**Endpoints** (ZITADEL's paths, under the issuer):

| Endpoint | Path | |
|---|---|---|
| discovery | `/.well-known/openid-configuration` | every endpoint on the issuer's own origin; `S256`, `EdDSA`, `client_secret_basic` and `client_secret_post` |
| authorization | `/oauth/v2/authorize` (`GET`, or a form `POST`) | no sign-in page: the first configured person (or the one `login_hint` names, by subject or e-mail) signs in and consents at once, and is sent back to `redirect_uri` with `code` and the request's `state` |
| token | `/oauth/v2/token` | `authorization_code` only |
| keys | `/oauth/v2/keys` | the TEST identity key (`test-identity-1`, Ed25519) |
| userinfo | `/oidc/v1/userinfo` | `sub`, and the profile claims of the access token's scopes |

- **Authorization.** The client must be the ready sign-in client of an active installation and
  `redirect_uri` exactly the one it registered (row 14); otherwise `400` with no redirect
  (`invalid_client`, `invalid_request`). `response_type=code` and the `openid` scope are required;
  a PKCE challenge is optional, but `S256` only, and enforced when sent; `nonce` goes into the ID
  token. Every authorization is a fresh sign-in (`auth_time` is now, whatever `prompt` and
  `max_age` ask). A refusal after that check goes back to `redirect_uri` as `error` with the `state`.
- **Token.** The client authenticates once, with HTTP Basic (`client_secret_basic`, its id and
  secret form-encoded) or in the body (`client_secret_post`), else `401 invalid_client`. A code is
  exchanged once (a failed attempt spends it too), within 600 s, with the same `redirect_uri` and
  the PKCE verifier, else `400 invalid_grant`. The answer:
  - `id_token`: EdDSA, signed with the key the keys endpoint publishes; `iss`, `sub` (the person's
    subject), `aud` and `azp` (the client id), `iat`, `exp` (an hour), `auth_time`, `nonce`, `sid`;
    with the `email` scope `email` (the person's `email`, else `ever-id.<subject>@example.com`) and
    `email_verified: true`; with `profile`, `name`. It carries none of the platform's `urn:ever:*`
    claims, so a product asks the platform about the identity (row 22);
  - `access_token`: a person token as the person routes take it (`aud: ["ever-platform"]`, `azp` the
    client id, `urn:ever:person_id`, `role`, the scopes, 900 s), with `expires_in`.
- **Not served.** No refresh token, token exchange, end-session or logout: a product signs in
  without them. Errors are OAuth errors (`{error, error_description}`), not problem documents.
- **The people.** The issuer signs in the configured `people` by subject, whatever `issuer` the
  configuration gives them, so a person link and an identity resolution name the person by the
  served issuer too. A person link for the served issuer is taken only once that person signed in
  through the installation's own client (`422 subject_unknown` before). An `id_token` sent with an
  identity resolution is checked: signed with that key, for the installation's own client, naming
  the same issuer and subject (else `404 not_found`).
- **Not recorded.** Sign-in calls are not Ever Platform API calls: they have no outbound-call row
  and never enter the call record. `GET /__mock/state` lists the completed sign-ins
  (`ever_id.sign_ins`: installation, client, subject, time).

---

## 2. Configuration

Every key is optional; `tools/mock-platform/mock.config.example.json` shows the defaults.

| Key | Default | Meaning |
|---|---|---|
| `issuer` | `https://mock-platform.test` | the origin in tokens, manifests, entitlements and assertion audiences; `https://` for the documents to verify (see *The address and the issuer*) |
| `clock` | real time (CLI) | `{start}` for a fixed clock (seconds), `{real: true}` for real time |
| `codes` | `EVC-TEST-0000-0001` (gauzy, ready), `EVC-TEST-0000-0003` (gauzy, pending approval), `EVC-TEST-0000-0004` (works), `EVL-TEST-0000-0002` (link) | connect and link codes with their product, organization, lifetime and approval state |
| `entitlement` | `tier: paid` with lookup, discoverability, handle, public profile and Ever ID sign-in | the content of issued entitlement documents |
| `integrations` | `{cloud_defaults: false, enabled: []}` | integrations consented at connect |
| `consent` | `{web_url: 'https://app.ever.co', allow_local_return: true}` | the address consent links point to, and whether their return address may be plain `http` on localhost (a development deployment; Ever Platform's own deployments take `https` only) |
| `lookup` | one salt version, one opted-in VAT number | lookup salts, opt-ins and claimed hashes |
| `people` | one Ever ID person, owner of the organization | people the person tokens are issued for and the Ever ID issuer signs in: `{issuer, subject, person_id, org_role, email?, name?}` |
| `ever_id` | `{issuer: null}` | the Ever ID issuer the mock serves; `null` is its own address with `/idp` (see *The Ever ID issuer*) |
| `limits` | the platform's rate limits | wrong codes per hour (connect codes per client address, link codes per installation, with `wrong_link_codes_per_address_hour` as the per-address backstop), tokens per hour per installation (`tokens_per_hour`), heartbeat interval, entitlement reads per hour, statistics reports per day (`stats_reports_per_day`), months stored per statistics id and day (`stats_periods_per_day`), new statistics ids per source address and hour (`stats_new_ids_per_address_hour`) and per day (`stats_new_ids_per_day`), lookup and discovery rates, device starts, webhook endpoints |
| `faults` | none | `keys_unavailable`, `webhooks_module_disabled`, `memberships_module_disabled` (a deployment that sends no membership events: a tenant link's member list answers `404 module_disabled`), `revoke_credential_at_call`, `connect_issuance_off` (a deployment that issues no connect or link codes: a well-formed redeem or link-code redemption answers 404, a malformed body still 422), `legal_unavailable` (no terms published: the legal texts and any consent write answer 503), `consent_links_unavailable` (consent links not configured: 503), `realtime_disabled` (the live stream is off: `503 realtime_disabled`), `realtime_busy` (`503 realtime_busy`, `Retry-After: 5`), `too_many_streams` (`429 too_many_streams`, `Retry-After: 30`) |

---

### 2.1 Integrations as the mock keeps them

- A call gated by a per-link integration names its tenant link in `Ever-Link-Id` (`422 validation_failed` at `#Ever-Link-Id` without it, or with a value that is not a tenant link id); an installation-wide integration (`instance_url`, `stats_link`, `ever_id_login`, `webhooks`, and `managed_operations` until its platform module exists) ignores the link. The apps mirror (`instanceMirrorApps`, `instanceListMirroredApps`) is gated as the platform's batch routes are (`any_link`): `Ever-Link-Id` is optional there; named, `app_sync` must be enabled for that link; not named, for at least one active link.
- The heartbeat's `integrations_denied` is the installation's whole local deny list: a key it names goes off on every link and reads `denied_by_policy`; a later heartbeat without the key lifts the deny. Switching an integration off with `reason: policy` adds the key to the list.
- The consent link takes an optional `return`, accepted only when its origin is one the redeem declared (`return_origins`, at most four, normalised).
- An App outside the six products connects as the platform lets it: `product: app:<app id>` with `kind: app`, no `serves_products`, and a code minted for that App (`POST /__mock/codes {code, product: "app:<id>"}`); another kind, a served product or another App's code is refused as on the platform, and the App's entitlement document names no product.
- An integration the catalog marks `coming_soon` reads `coming_soon` and cannot be enabled through the API, as on Ever Platform; `POST /__mock/consent` still enables one, so a product can test what comes next.

## 3. The call record

`GET /__mock/requests` answers one entry per call, in order:

```json
{ "ts": "2026-10-02T04:05:46Z", "method": "POST", "path_template": "/v1/connect/redeem", "row": 3,
  "status": 201, "user_agent": "ever-connect-sdk/1.0.0 (gauzy/96.2.1)", "idempotency_key": "…",
  "body_sha256": "…" }
```

`row` is the outbound-call row of the operation (`null` for a call outside the table). The record never holds a body, a code, an assertion, a token or a secret: only the SHA-256 of the body. The egress audit compares it with the rows a mode allows (`tools/egress-audit/assert-call-log.mjs`). The controls below, and the sign-in calls of the Ever ID issuer, are never recorded.

---

## 4. Controls (`/__mock/*`)

`instance_id` is optional wherever it appears: the last connected installation is used.

| Control | Body | Effect |
|---|---|---|
| `GET /__mock/healthz` | | `{ok: true}` |
| `GET /__mock/requests` | | the call record |
| `GET /__mock/state` | | installations, links, integration states, feeds, statistics reports, managed operations, the Ever ID issuer and its sign-ins (`ever_id`) |
| `GET /__mock/tls/ca` | | the TEST CA certificate (PEM) the https listener's certificate is issued under |
| `POST /__mock/reset` | | empties the state and the record |
| `POST /__mock/clock` | `{set}` or `{advance}` (seconds) | moves the clock; expires managed operations past their window |
| `POST /__mock/keys/rotate` | | rotates the entitlement key (the old one stays `previous`) and re-signs the key manifest; as on the platform, the manifest is also re-signed every 7 days of mock time (it lives 30 days) |
| `POST /__mock/codes` | `{code, kind?, product?, org?, expires_in_s?, pending_approval?}` | adds a code |
| `POST /__mock/codes/revoke` | `{code}` | revokes a code, as an organization admin does in app.ever.co: its redemption answers `422 code_invalid` |
| `POST /__mock/approve` | `{instance_id}` or `{user_code \| device_code, org?}` | approves a pending installation or a device-first connect |
| `POST /__mock/emit` | `{type, data, subject?}` | puts an event of the instance audience on the feed (validated against its schema) |
| `POST /__mock/entitlement/reissue` | `{link?}` | issues a new entitlement document (higher `seq`) and notifies the feed |
| `POST /__mock/consent` | `{integration, link?, enabled?, consent_source?, operator_accept?}` | records a consent as app.ever.co would (`operator_accept: "pending"` waits for the operator) |
| `POST /__mock/revoke` | `{integration, link?}` | revokes a consent |
| `POST /__mock/disconnect` | | disconnects the installation from the platform side |
| `POST /__mock/revoke-instance` | | revokes the installation's credential |
| `POST /__mock/person-token` | `{sub?, role?, azp?, auth_time? \| auth_age_s?, ttl?, scope?}` | an Ever ID token for the person routes, as the Ever ID issuer's access token but without a sign-in (its `iss` is that issuer; step-up freshness through `auth_time`; `scope: "apps:read"` for the App Launcher's feeds) |
| `POST /__mock/launcher` | `{org_id, installs?, apps?}` | what the organization's App Launcher feeds answer (`listInstalls`, `listOrganizationApps`; empty by default); a token without `apps:read` gets `403 session_required`, an organization the person does not reach through the calling installation `404` |
| `POST /__mock/memberships` | `{org_id?, members}` | the members a tenant link of the organization answers (`instanceListLinkMemberships`, row 38), each `{identity_issuer, identity_subject, role}`; without `org_id`, the installation's organization; unseeded, the configured `people`. Pages come in issuer, then subject order with an opaque cursor (a cursor the mock never handed out, or a `limit` outside 1..100, answers `422 validation_failed`), a link the installation does not hold `404 not_found`; `product_user_ref` is named when a person link of the installation holds the member's Ever ID |
| `POST /__mock/provision-intent` | `{expires_in_s?}` | a signed provisioning intent to complete |
| `POST /__mock/install` | `{state?}` | an install request from apps.ever.co |
| `POST /__mock/provider-grant` | `{status?, role?}` | a provider access grant |
| `POST /__mock/managed/request` | `{kind, params, expires_in_s?}` | requests a managed operation (needs the `managed_operations` integration, else `403 integration_disabled`) |
| `GET /__mock/managed/operations` | | the managed operations with their state and results |
| `POST /__mock/webhook-delivery` | `{webhook_id, state?}` | a delivery of a webhook endpoint |
| `POST /__mock/faults` | `{keys_unavailable?, webhooks_module_disabled?, memberships_module_disabled?, revoke_credential_at_call?, connect_issuance_off?, legal_unavailable?, consent_links_unavailable?, realtime_disabled?, realtime_busy?, too_many_streams?}` | switches faults on and off |
| `POST /__mock/person-request` | `{kind: deletion \| export, …}` | a deletion or export request for a person on the feed |

The connect key rotates as on the platform. `POST /v1/instances/me/keys` takes the new public key and two proofs: `current_key_proof`, signed with the current connect key, and `new_key_proof`, signed with the new key. Both carry the claims of a client assertion with `aud` = `<issuer>/v1/instances/me/keys` and `cnf.jkt` = the RFC 7638 thumbprint of the new key, each with its own `jti`. Any proof that fails answers `401 invalid_client`; the current key, or a key an installation holds or held, answers `422 public_jwk_invalid`. `signRotationProof` (from `ever-mock-platform/keys`; in a product, `@ever-co/connect-tools/mock-platform/keys`) builds a proof with the TEST keys. Tokens minted with the replaced key work until its 7-day overlap ends; rotating again inside the overlap stops them at once (`401 unauthorized`: mint a new token). The token endpoint mints at most 60 tokens an hour per installation, then answers `429 rate_limited` with `Retry-After`: keep a token for its hour.

The live event stream (`GET /rt/sse`, row 35) is served, and its stream is finite: `sys.hello` (its `id` is the cursor to resume from), the events of the installation's own `instance/<id>` topic after `Last-Event-ID` (the event feed's ids are the cursors; an unknown one is answered with `sys.resync {reason: unknown_cursor}` right after `sys.hello`), then `sys.closed {reason: reauthenticate}`, so a product's reconnect path runs on every read. Public topics (`system`, `profile/<handle>`, `listing/<id>`) need no credential (any credential reaches them; a bearer that is not one of the mock's instance tokens counts as another credential) and carry no events here; a private topic needs the instance token (`401 unauthorized` without a credential), and one topic out of the credential's reach refuses the whole request (`403 topic_forbidden`). The topic grammar and limits are the platform's (`422 topic_invalid`: at most 20 topics with a token, 4 without, 1,024 characters). The faults `realtime_disabled`, `realtime_busy` and `too_many_streams` answer the platform's 503 and 429; a deployment of Ever Platform may keep the stream off, so a product falls back to the event feed on `503 realtime_disabled`.

---

## 5. Scenarios the SDK tests run

The mock's own tests (`tools/mock-platform/test/`) are the reference for how to drive it:

- `rows.test.mjs`: the good path of every operation and every documented `(status, code)` pair, with every success answer validated against the contract's response schema;
- `sample-flow.test.ts`: connect, link, entitlement, feed and statistics in the order a product runs them;
- `in-product-consent.test.mjs`: the consent dialog after a fresh Ever ID sign-in;
- `ever-id.test.mjs`: a whole sign-in at the Ever ID issuer through an installation's own client
  (discovery, authorization with PKCE, state and nonce, the code exchange, the ID token checked
  against the published key, userinfo), over plain http and over https under the TEST CA, then the
  person link and the identity resolution of the person it signed in, and every refusal; the TEST
  CA's name constraints (a certificate signed with its key for any other host fails in Node TLS);
- `managed.test.mjs`: scenario `managed-backup`, a fixture executor on the SDK's managed-operation runner;
- `issuance.test.mjs`: a deployment that issues no connect codes (`connect_issuance_off`), and the assertion rules;
- `memberships.test.mjs`: a tenant link's members page by page, the product user of a person link, and the refusals (an unknown cursor, a link no longer held, `memberships_module_disabled`);
- `rows-core.test.mjs`: the core rows in depth, among them the connect-key rotation and its proofs, the token limit, the link-code windows, the live stream's frames and resume, and the statistics report checks in the platform's order (media type, size, key, signature shape, key id, signature, strict JSON, schema, key pin, day window);
- `stats-sender.test.ts`: the SDK's statistics signer and sender against the mock: the goldens are accepted and then superseded, a second key is told to reset the identity, and for every statistics fixture the SDK's own verdict equals the mock's answer.
