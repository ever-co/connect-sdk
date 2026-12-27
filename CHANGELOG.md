# Changelog

Notable changes of the Ever Connect SDK (`@ever-co/connect-sdk`, `@ever-co/connect-contracts`,
`@ever-co/connect-tools`, the `ever-connect-sdk` and `ever-connect-contracts` crates, and the mock
platform). Versions are released together.

## Unreleased

### Fixed

- Egress audit, browser walk: a page is read once it has settled, not 500 ms after it was opened. A
  hash route opens inside the loaded document, so there is no load to wait for: on a slow machine the
  page before it was still on screen, its links were filed under the new route (`dom_never_allowed`
  on a route that has no such link) and the new route's own links were never checked. A page has
  settled when its elements and the URLs they point at stay the same and no new request is made or
  unanswered, for 1 s in the document already loaded and for 2 s after a load. A hash route must also
  have replaced the page on screen; one that did not is opened again in a fresh document and listed
  as `reopened`, like one whose navigation the app dropped.
- The retry of a hash route that failed is made in a fresh document. A document that never finished
  loading used to fail every route after it as well.
- A page that never settles within `ui_page_timeout_s` is a fault after its one retry, naming what
  kept it busy. It used to be read as it was.

### Added

- Egress audit: the report's `browser` section and `visits.json` list the routes read while a data
  request was unanswered for 15 s (`open_requests`): one the app keeps open, or one too slow to wait
  for.

### Upgrading from 1.0.0-rc.11

- Egress audit: a route that adds or removes elements without end now faults the run, naming the
  route. Text, classes and styles may change, an element may be drawn anew, and the same request may
  be made again and again (a poll).
- The browser walk takes as long as the product needs to render each route, instead of 500 ms.

## 1.0.0-rc.11 (2026-12-21)

### Added

- TypeScript and Rust clients can request a scoped SI app token for one enrolled tenant link.
  The new operation uses a dedicated installation credential and a mapped member or Ever ID.
  It requests only `si:ask` and checks the configured SI audience and five-minute lifetime bound.
- The mock platform and outbound operation list now include the pending token route.

### Upgrading from 1.0.0-rc.10

Pin the SDK, contracts and tools to the same candidate. Existing clients can keep the operation
disabled. Configure the trusted server and verify enrollment before opting in. Never forward the
installation credential to SI or return either credential to a browser. The SI receiver still has
to verify the signature, scope, current membership and link.

## 1.0.0-rc.10 (2026-12-08)

The contract, the SDK and the mock platform are those of 1.0.0-rc.9; only the egress audit's browser
walk changes. Like 1.0.0-rc.9, it is published from ever-co's own CI without an npm provenance
attestation.

### Fixed

- Egress audit, browser walk with hash routing: a route that ends on the route the page already
  showed is opened again in a fresh document. A hash route opens inside the loaded document, and an
  app may drop that navigation (a router puts the URL back when a navigation of the page it leaves
  supersedes it); the walk then read the page it came from under the route it asked for, so a link
  the baseline accepts on one route was reported on another (`dom_never_allowed`), at random. A
  route that still ends there is the app's own redirect, read as before. `visits.json` marks such a
  visit `reopened`, and the report's `browser` section lists them (`reopened`).

### Upgrading from 1.0.0-rc.9

- Nothing to change: pin `1.0.0-rc.10` (a product's egress audit takes the walk fix with
  `@ever-co/connect-tools`).

## 1.0.0-rc.9 (2026-12-07)

### Added

- An App names its own product in the `User-Agent`: `userAgentProduct.product` (TypeScript) and
  `ClientOptions::product` (Rust) accept `app:<app id>` (a canonical ULID), the product the App
  redeemed its connect code for; anything else that is not a product is still refused before any
  request. TypeScript also exports `isAppProduct` and the `AppProduct` type.
- `examples/app-connect`: a minimal App that redeems its connect code (`kind: app`), keeps its key in
  a private state file and sends heartbeats, tested against the mock platform with every answer
  checked against the contract, and with an opt-in test against a real API.
- A tenant link's members (`GET /v1/instances/me/tenant-links/{link}/memberships`, operation
  `instanceListLinkMemberships`, outbound-call row 38): the re-read a product makes after the event
  feed answered `410 resync_required`. TypeScript: `client.instances.tenantLinks.memberships(linkId,
  { cursor, limit })` for one page and `allMemberships(linkId, { maxPages })` for every page. Rust:
  `EverPlatformClient::link_memberships` and `all_link_memberships`. A deployment that sends no
  membership events answers `404 module_disabled`.
- Bounded cursor-paged reads: `readPages` and `readAllPages` (TypeScript) and `Pager` (Rust) read
  every page and stop with `PagingError` / `Error::Paging` (`cursor_repeated`, `too_many_pages`,
  `malformed_page`) rather than answer part of a list.
- Mock platform: the member list of a tenant link (`POST /__mock/memberships` seeds an
  organization's members) and the fault `memberships_module_disabled`.
- Mock platform: the Ever ID issuer of the sign-in clients it hands out (row 14), so a product signs
  a person in through its own client and then makes the person link (row 19) and the identity
  resolution (row 22) with nothing outside the mock. OpenID Connect discovery, authorization (no
  sign-in page: a configured person consents at once; PKCE `S256`, `state`, `nonce`), the code
  exchange (`client_secret_basic` or `client_secret_post`; an EdDSA ID token and a person access
  token), the keys and userinfo, at `<the mock's address>/idp` or `ever_id.issuer`. These calls are
  not recorded; `GET /__mock/state` lists the sign-ins. `--tls-port` (`TLS_PORT`, 8443 in the image)
  serves the mock over https too, under a TEST CA (`@ever-co/connect-tools/mock-platform/tls`,
  `GET /__mock/tls/ca`), because the products take a plain-http issuer on their own machine only.
  The TEST CA's key comes from a public seed, so its certificate's critical name constraints let
  it sign for `localhost`, `mock-platform`, `*.test` and loopback and private addresses only
  (`TEST_CA_PERMITS`): trusting it cannot let anyone impersonate another host.
  An `id_token` sent with an identity resolution is now checked. See `docs/mock-platform.md`.
- Egress audit: the mock's Ever ID issuer is `https://<subnet>.252:8443/idp`, and its TEST CA is
  written beside the TEST root file (`/ever-audit/mock-platform-ca.pem`, for `NODE_EXTRA_CA_CERTS`)
  and trusted by the driver, so an adapter completes a sign-in in `every_trigger`.
- `LinkMembership` and `LinkMembershipPage` types in `@ever-co/connect-contracts`.
- `Ever-Link-Id` on the apps mirror and the install status report, which the platform's contract does
  not declare yet. The mirror (`instanceMirrorApps`, `instanceListMirroredApps`) takes it optionally,
  as Ever Platform's `any_link` gate does. TypeScript: `mirrorApps.push(batch, linkId?)`, and
  `mirrorApps.list(cursor, limit, link)` sends `link` as the header too. The install status report
  requires it, as the per-link `marketplace_installs` gate does: TypeScript
  `instances.installs.reportStatus(installId, linkId, report)`, and in both languages a call without
  a link is refused before it is sent (`link_required`). Products no longer need to add the header
  in their own transport.
- The App Launcher lists the Apps an organization added itself (`source_system: manual` in
  `GET /v1/orgs/{org}/apps`), as Ever Platform's own launcher does: `mapApps` opens such an App at
  its own `https` address (`url`) until it is removed (`archived`), whether it is `registered` or
  `live`, in the feed's order beside the other apps. It has no deployments, and a deployment never
  stands in for its address. `LauncherApp` gains the optional `source_system` and `url`; a product
  that passes the feed's items as they are needs no change.

### Changed

- The npm packages are published from ever-co's own CI (the release workflow run in-cluster), which
  has no GitHub OIDC identity: 1.0.0-rc.9 carries no npm provenance attestation (1.0.0-rc.8 does).
  The workflow still attests provenance wherever it runs on GitHub-hosted Actions.
- The contract follows Ever Platform's contract scope 1.8.0: the operation above, the
  `works_apps` integration (coming soon), Ever Rec among the products of `provisioning`, the
  fields an organization's own Apps carry, and two problem codes (`listing_changed`,
  `licence_check_required`).
- The mock platform gates the apps mirror as Ever Platform does: without `Ever-Link-Id` it answers
  while `app_sync` is enabled for any active link (it used to require the header).
- The mock platform's ready sign-in client (row 14) names the Ever ID issuer it now serves, and the
  TEST tokens of `POST /__mock/person-token` carry that issuer as `iss` (both used to name
  `<issuer>/idp`, `https://mock-platform.test/idp` by default, which nothing served).
- The mirror's vocabularies stay open, as in the platform's contract: an app or deployment status,
  an environment, an owner (`managed_by`) or a kind the SDK does not list is sent as it is, and an
  outcome or refusal code it does not list reaches the caller unchanged (tests in both languages).
- The contract sync reads a one-line design `description` or `summary` that starts with a backtick
  as the quoted string it was meant to be, with a warning, as it already did for one holding `: `.
- Consent scopes that changed since `1.0.0-rc.8` (`contracts/integrations/scope-versions.lock.json`
  pins each scope's SHA-256 with its version):
  - `app_sync` is at scope version 2. Ever Platform takes a consent at the current version only (an
    older one answers `422 scope_version_outdated`), and a link whose `app_sync` consent predates
    version 2 moves nothing until it is consented to again at version 2. A product that shows the
    `app_sync` consent screen, sends its `scope_version` or pins its scope hash takes all three from
    this release.
  - `provider_access` is at scope version 2: it declares what moves.
  - New: `provisioning` (scope version 2) and `works_apps` (scope version 1, coming soon).

The operation id is the one products used while they registered the route themselves, so a
product's "add it when the SDK lacks it" guard keeps the SDK's entry.

### Fixed

- Rust: `serde_json` 1.0.157, for RUSTSEC-2026-0649 (deserializing `RawValue` from a map skipped JSON
  validation) and RUSTSEC-2026-0650 (parsing a `Value` from untrusted input could overflow the stack).
- Rust: `ed25519-dalek` 3 (with `curve25519-dalek` 5.1) replaces 2.2 / 4.1.3, which `cargo deny`
  refused under RUSTSEC-2026-0620 (AVX-512 backend scalar multiplication). The SDK's signing and
  verifying code is unchanged; `pin-project-lite` 0.2.19 replaces the yanked 0.2.17.
- `STEP_UP_EXCLUDED_KEYS` and `stepUpAllowed` / `step_up_allowed` list `works_apps` with
  `instance_url` and `counterparty_discoverable`: Ever Platform consents it in app.ever.co only and
  answers a product's own consent write for it `403 session_required`.

### Also since 1.0.0-rc.8 (before this changelog began)

- The App Launcher's two feeds (contract scope 1.7.0, outbound-call rows 36 and 37) and the launcher
  data for a product's header; launcher tiles follow Ever Platform's deployment states.
- Mock platform: an App connects as `kind: app` with its own connect code; docs on connecting an App
  to Ever Platform.
- Contract syncs with the platform: the installation client `DELETE` and the in-product consent
  scheme, device-first connect (row 29), provision intents (row 26), contract scope 1.3.0 (lookup,
  app mirror, billing link, usage and managed results served), company sign-in discovery, plugin
  installs, provider access and App instances; a person link needs a sign-in through the
  installation.
- Egress audit: product services resolve compose names on Kubernetes runners, and driver steps time
  out cleanly.
- Rust: `url` 2.5.9 (RUSTSEC-2026-0592). Dev toolchain: patched `vite`, `esbuild` and `fast-uri`.
  The npm `repository.url` and the image source label point at `ever-co/connect-sdk`.

### Upgrading from 1.0.0-rc.8

- Re-vendor the integration definitions, so the `app_sync` consent screen, `scope_version` and scope
  hash are version 2.
- Pass the tenant link to the SDK: `mirrorApps.push(batch, linkId)` and `mirrorApps.list(cursor,
  limit, link)` for the apps mirror, `instances.installs.reportStatus(installId, linkId, report)`
  (or `linkId` / `link_id` in `CallInput`) for the install status report. A transport that added
  `Ever-Link-Id` itself is no longer needed.
- Send the product's own app and deployment statuses, environments and owners as they are: the
  mirror's request body no longer limits them to a closed list.
