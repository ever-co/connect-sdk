// The Ever ID issuer (routes/ever-id.mjs): an installation's own sign-in client (row 14) signs a
// configured person in with the authorization code flow (PKCE, state, nonce), over plain http and
// over https under the TEST CA; the person it signed in is then linked (row 19) and resolved (row 22).
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  X509Certificate,
} from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { checkServerIdentity, createServer as createTlsServer, connect as tlsConnect } from 'node:tls';
import { afterEach, describe, expect, it } from 'vitest';
import { createMockPlatform } from '../src/server.mjs';
import {
  ipBytes,
  localNames,
  makeTestCaCertificate,
  serverCertificate,
  TEST_CA_PERMITS,
  testCa,
  testCaPem,
  testCaPermits,
} from '../src/tls.mjs';
import { expectOk, expectProblem, startMock } from './helpers.mjs';

const REDIRECT = 'https://gauzy.example.com/api/auth/zitadel/callback';
const SUBJECT = '275396402232829475';
const PERSON_ID = '01JMQCKPERS0N00000000000P1';

let env;
afterEach(async () => {
  await env?.close();
  env = null;
});

/** One request, redirects not followed; over https, the TEST CA is the only trusted root. */
function send(url, { method = 'GET', headers = {}, body, trustTestCa = true } = {}) {
  const u = new URL(url);
  const https = u.protocol === 'https:';
  return new Promise((resolve, reject) => {
    const req = (https ? httpsRequest : httpRequest)(
      u,
      { method, headers, agent: false, ...(https && trustTestCa ? { ca: testCaPem() } : {}) },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try {
            parsed = text ? JSON.parse(text) : null;
          } catch {
            parsed = text;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, body: parsed });
        });
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

function pkce() {
  const verifier = b64url(randomBytes(32));
  return { verifier, challenge: b64url(createHash('sha256').update(verifier).digest()) };
}

/** A connected installation with `ever_id_login` on and its ready sign-in client (row 14). */
async function readyClient(config = {}, { tls = false } = {}) {
  env = await startMock(config);
  if (tls) env.tls = await env.mock.listenTls(0, '127.0.0.1');
  const c = await env.connect();
  await env.admin('consent', { integration: 'ever_id_login' });
  const asked = await env.call('POST', '/v1/instances/me/oidc-client', {
    token: c.token,
    body: { redirect_uri: REDIRECT, logout_uri: 'https://gauzy.example.com/api/auth/zitadel/logout' },
    headers: { 'idempotency-key': 'ever-id-client-1' },
  });
  expectOk(expect, asked, 202, 'instanceRequestOidcClient');
  const ready = await env.call('GET', '/v1/instances/me/oidc-client', { token: c.token });
  expectOk(expect, ready, 200, 'instanceGetOidcClient');
  expect(ready.body.status).toBe('ready');
  return { c, clientId: ready.body.client_id, secret: ready.body.client_secret, issuer: ready.body.issuer };
}

/** The ready sign-in client and the discovery document of the issuer it names. */
async function signInClient(config = {}, opts = {}) {
  const client = await readyClient(config, opts);
  const discovery = await send(`${client.issuer}/.well-known/openid-configuration`);
  expect(discovery.status, discovery.text).toBe(200);
  return { ...client, discovery: discovery.body };
}

/** The authorization request, as a browser sends it: the answer and the redirect it names. */
async function authorize(client, params = {}) {
  const url = new URL(client.discovery.authorization_endpoint);
  const query = {
    response_type: 'code',
    client_id: client.clientId,
    redirect_uri: REDIRECT,
    scope: 'openid profile email',
    ...params,
  };
  for (const [k, v] of Object.entries(query)) if (v !== undefined) url.searchParams.set(k, v);
  const r = await send(url.href);
  return { ...r, location: r.headers.location ? new URL(r.headers.location) : null };
}

/** The code exchange, the client authenticated with HTTP Basic (or in the body: `post`). */
function exchange(client, { code, verifier, redirectUri = REDIRECT, secret = client.secret, post = false, grant = 'authorization_code' }) {
  const form = new URLSearchParams({ grant_type: grant, code, redirect_uri: redirectUri });
  if (verifier) form.set('code_verifier', verifier);
  const headers = { 'content-type': 'application/x-www-form-urlencoded' };
  if (post) {
    form.set('client_id', client.clientId);
    form.set('client_secret', secret);
  } else
    headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(secret)}`).toString('base64')}`;
  return send(client.discovery.token_endpoint, { method: 'POST', headers, body: form.toString() });
}

/** A whole sign-in: {pk, auth, tokens}. */
async function signIn(client, params = {}) {
  const pk = pkce();
  const auth = await authorize(client, {
    state: 'st-1',
    nonce: 'n-1',
    code_challenge: pk.challenge,
    code_challenge_method: 'S256',
    ...params,
  });
  expect(auth.status, auth.text).toBe(302);
  const tokens = await exchange(client, { code: auth.location.searchParams.get('code'), verifier: pk.verifier });
  expect(tokens.status, tokens.text).toBe(200);
  return { pk, auth, tokens };
}

/** Verifies a JWS against a JWKS with node:crypto alone: {ok, header, payload}. */
function verifyWithJwks(token, jwks) {
  const [h, p, s] = token.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  const ok =
    Boolean(jwk) && verify(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(s, 'base64url'));
  return { ok, header, payload: JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) };
}

describe('the Ever ID issuer', () => {
  it("is served at the issuer the sign-in client names: the mock's own loopback address with /idp, every endpoint on that origin", async () => {
    const client = await signInClient();
    expect(client.issuer).toBe(`${env.url}/idp`);
    expect(env.mock.everIdIssuer).toBe(client.issuer);
    expect(client.clientId).toMatch(/^inst-[0-9A-HJKMNP-TV-Z]{26}$/);
    const d = client.discovery;
    expect(d.issuer).toBe(client.issuer);
    for (const k of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri'])
      expect(d[k].startsWith(`${client.issuer}/`), k).toBe(true);
    expect(d.code_challenge_methods_supported).toEqual(['S256']);
    expect(d.token_endpoint_auth_methods_supported).toContain('client_secret_basic');
    expect(d.id_token_signing_alg_values_supported).toEqual(['EdDSA']);
    const jwks = await send(d.jwks_uri);
    expect(jwks.status).toBe(200);
    expect(jwks.body.keys).toEqual([
      expect.objectContaining({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: 'test-identity-1' }),
    ]);
  });

  it('signs the configured person in: code flow with PKCE, state and nonce; the ID token verifies against the published key', async () => {
    const client = await signInClient();
    const { auth, tokens } = await signIn(client);
    expect(`${auth.location.origin}${auth.location.pathname}`).toBe(REDIRECT);
    expect(auth.location.searchParams.get('state')).toBe('st-1');
    expect(tokens.headers['cache-control']).toBe('private, no-store');
    expect(tokens.headers.pragma).toBe('no-cache');
    expect(tokens.body).toMatchObject({ token_type: 'Bearer', expires_in: 900, scope: 'openid profile email' });

    const jwks = (await send(client.discovery.jwks_uri)).body;
    const id = verifyWithJwks(tokens.body.id_token, jwks);
    expect(id.ok).toBe(true);
    expect(id.header).toEqual({ alg: 'EdDSA', kid: 'test-identity-1', typ: 'JWT' });
    const now = env.now();
    expect(id.payload).toMatchObject({
      iss: client.issuer,
      sub: SUBJECT,
      aud: [client.clientId],
      azp: client.clientId,
      nonce: 'n-1',
      iat: now,
      exp: now + 3600,
      auth_time: now,
      email: `ever-id.${SUBJECT}@example.com`,
      email_verified: true,
      name: 'Ever ID user',
    });
    // No platform claims: a product asks the platform about the identity (row 22).
    expect(Object.keys(id.payload).filter((k) => k.startsWith('urn:ever:'))).toEqual([]);

    // The access token is a person token of the same issuer: userinfo, and the person routes, take it.
    const access = verifyWithJwks(tokens.body.access_token, jwks);
    expect(access.ok).toBe(true);
    expect(access.payload).toMatchObject({ iss: client.issuer, sub: SUBJECT, azp: client.clientId, 'urn:ever:person_id': PERSON_ID });
    const info = await send(client.discovery.userinfo_endpoint, { headers: { authorization: `Bearer ${tokens.body.access_token}` } });
    expect(info.status, info.text).toBe(200);
    expect(info.body).toEqual({ sub: SUBJECT, email: `ever-id.${SUBJECT}@example.com`, email_verified: true, name: 'Ever ID user' });
    const me = await env.call('GET', '/v1/me/context', { token: tokens.body.access_token });
    expectOk(expect, me, 200, 'getMyContext');
    expect(me.body.identity).toMatchObject({ issuer: client.issuer, subject: SUBJECT });

    // Sign-in calls are not platform calls: listed under ever_id, never in the call record.
    const dump = await env.call('GET', '/__mock/state');
    expect(dump.body.ever_id).toEqual({
      issuer: client.issuer,
      sign_ins: [{ instance_id: client.c.instanceId, client_id: client.clientId, subject: SUBJECT, at: now }],
    });
    const calls = await env.call('GET', '/__mock/requests');
    expect(calls.body.filter((e) => e.row === null || /idp|oauth|oidc\/v1/.test(e.pathTemplate))).toEqual([]);
  });

  it("links (row 19) and resolves (row 22) the person it signed in, once they signed in through this installation's client", async () => {
    const client = await signInClient();
    const link = {
      product_user_ref: 'user-1',
      identity_issuer: client.issuer,
      identity_subject: SUBJECT,
      link_method: 'explicit',
    };
    const early = await env.call('POST', '/v1/instances/me/person-links', { token: client.c.token, body: link });
    expectProblem(expect, early, 422, 'subject_unknown');

    const { tokens } = await signIn(client);
    const linked = await env.call('POST', '/v1/instances/me/person-links', { token: client.c.token, body: link });
    expectOk(expect, linked, 201, 'instanceCreatePersonLink');
    expect(linked.body.person_id).toBe(PERSON_ID);

    const resolved = await env.call('POST', '/v1/identity/resolve', {
      token: client.c.token,
      body: { issuer: client.issuer, subject: SUBJECT },
    });
    expectOk(expect, resolved, 200, 'resolveIdentity');
    expect(resolved.body.person.id).toBe(PERSON_ID);
    expect(resolved.body.identity).toMatchObject({ issuer: client.issuer, subject: SUBJECT });
    // An id_token sent along is checked: the sign-in's ID token passes, the access token (another
    // audience) does not.
    const ask = { issuer: client.issuer, subject: SUBJECT };
    const withIdToken = await env.call('POST', '/v1/identity/resolve', {
      token: client.c.token,
      body: { ...ask, id_token: tokens.body.id_token },
    });
    expectOk(expect, withIdToken, 200, 'resolveIdentity');
    const withAccess = await env.call('POST', '/v1/identity/resolve', {
      token: client.c.token,
      body: { ...ask, id_token: tokens.body.access_token },
    });
    expectProblem(expect, withAccess, 404, 'not_found');
    // Another issuer's name for the same subject is another identity: not linked here.
    const seedName = await env.call('POST', '/v1/identity/resolve', {
      token: client.c.token,
      body: { issuer: 'https://auth.ever.co', subject: SUBJECT },
    });
    expectProblem(expect, seedName, 404, 'not_found');
  });

  it('signs in the person login_hint names (subject or e-mail); a client_secret_post client too', async () => {
    const people = [
      { issuer: 'https://auth.ever.co', subject: SUBJECT, person_id: PERSON_ID, org_role: 'owner' },
      {
        issuer: 'https://auth.ever.co',
        subject: '275396402232829476',
        person_id: '01JMQCKPERS0N00000000000P2',
        org_role: 'member',
        email: 'Member@Example.com',
        name: 'A member',
      },
    ];
    const client = await signInClient({ people });
    const pk = pkce();
    const auth = await authorize(client, { login_hint: 'member@example.com', code_challenge: pk.challenge, code_challenge_method: 'S256' });
    const tokens = await exchange(client, { code: auth.location.searchParams.get('code'), verifier: pk.verifier, post: true });
    expect(tokens.status, tokens.text).toBe(200);
    const id = JSON.parse(Buffer.from(tokens.body.id_token.split('.')[1], 'base64url').toString('utf8'));
    expect(id).toMatchObject({ sub: '275396402232829476', email: 'member@example.com', name: 'A member' });
    expect(id.nonce).toBeUndefined();
    const unknown = await authorize(client, { login_hint: 'nobody@example.com', state: 's' });
    expect(unknown.status).toBe(302);
    expect(Object.fromEntries(unknown.location.searchParams)).toMatchObject({ error: 'access_denied', state: 's' });
  });

  it('refuses an unknown or turned-off client and a redirect_uri it did not register, without redirecting', async () => {
    const client = await signInClient();
    const unknown = await authorize(client, { client_id: 'inst-01JMQCK0RG000000000000000Z' });
    expect(unknown.status).toBe(400);
    expect(unknown.location).toBeNull();
    expect(unknown.body.error).toBe('invalid_client');
    const elsewhere = await authorize(client, { redirect_uri: 'https://attacker.example/cb' });
    expect(elsewhere.status).toBe(400);
    expect(elsewhere.location).toBeNull();
    expect(elsewhere.body.error).toBe('invalid_request');
    expect((await env.call('DELETE', '/v1/instances/me/oidc-client', { token: client.c.token })).status).toBe(204);
    const off = await authorize(client);
    expect(off.status).toBe(400);
    expect(off.body.error).toBe('invalid_client');
  });

  it('answers a bad authorization request at the redirect_uri, with the state', async () => {
    const client = await signInClient();
    const cases = [
      [{ response_type: 'token' }, 'unsupported_response_type'],
      [{ scope: 'profile email' }, 'invalid_scope'],
      [{ code_challenge: pkce().challenge, code_challenge_method: 'plain' }, 'invalid_request'],
      [{ code_challenge: 'short', code_challenge_method: 'S256' }, 'invalid_request'],
    ];
    for (const [params, error] of cases) {
      const r = await authorize(client, { state: 'keep-me', ...params });
      expect(r.status, JSON.stringify(params)).toBe(302);
      expect(`${r.location.origin}${r.location.pathname}`).toBe(REDIRECT);
      expect(r.location.searchParams.get('error'), JSON.stringify(params)).toBe(error);
      expect(r.location.searchParams.get('state')).toBe('keep-me');
      expect(r.location.searchParams.get('code')).toBeNull();
    }
  });

  it('keeps the query of a redirect_uri when it answers there', async () => {
    const client = await signInClient();
    // Row 14 registers no query; a client stored with one (set here directly) still gets it back.
    const withQuery = `${REDIRECT}?tenant=acme&note=a%20b`;
    env.state.instances.get(client.clientId.slice('inst-'.length)).oidc.redirect_uri = withQuery;
    const pk = pkce();
    const ok = await authorize(client, {
      redirect_uri: withQuery,
      state: 'st-q',
      code_challenge: pk.challenge,
      code_challenge_method: 'S256',
    });
    expect(ok.status, ok.text).toBe(302);
    expect(`${ok.location.origin}${ok.location.pathname}`).toBe(REDIRECT);
    expect([...ok.location.searchParams.keys()]).toEqual(['tenant', 'note', 'code', 'state']);
    expect(ok.location.searchParams.get('tenant')).toBe('acme');
    expect(ok.location.searchParams.get('note')).toBe('a b');
    expect(ok.location.searchParams.get('state')).toBe('st-q');
    const tokens = await exchange(client, { code: ok.location.searchParams.get('code'), verifier: pk.verifier, redirectUri: withQuery });
    expect(tokens.status, tokens.text).toBe(200);
    const refused = await authorize(client, { redirect_uri: withQuery, response_type: 'token', state: 'st-e' });
    expect(refused.status).toBe(302);
    expect([...refused.location.searchParams.keys()]).toEqual(['tenant', 'note', 'error', 'state']);
    expect(refused.location.searchParams.get('error')).toBe('unsupported_response_type');
  });

  it("exchanges a code once, within 600 s, with the same redirect_uri, the PKCE verifier and the client's own secret", async () => {
    const client = await signInClient();
    const fresh = async () => {
      const pk = pkce();
      const auth = await authorize(client, { code_challenge: pk.challenge, code_challenge_method: 'S256' });
      return { code: auth.location.searchParams.get('code'), verifier: pk.verifier };
    };
    const grantError = (r, error) => {
      expect(r.status, r.text).toBe(error === 'invalid_client' ? 401 : 400);
      expect(r.body.error).toBe(error);
    };

    const wrongSecret = await exchange(client, { ...(await fresh()), secret: 'ics_wrong' });
    grantError(wrongSecret, 'invalid_client');
    expect(wrongSecret.headers['www-authenticate']).toMatch(/^Basic /);

    const a = await fresh();
    grantError(await exchange(client, { ...a, verifier: pkce().verifier }), 'invalid_grant');
    // The failed attempt spent the code.
    grantError(await exchange(client, a), 'invalid_grant');

    const b = await fresh();
    grantError(await exchange(client, { ...b, redirectUri: 'https://gauzy.example.com/other' }), 'invalid_grant');

    const c = await fresh();
    grantError(await exchange(client, { code: c.code }), 'invalid_grant');

    const d = await fresh();
    expect((await exchange(client, d)).status).toBe(200);
    grantError(await exchange(client, d), 'invalid_grant');

    const e = await fresh();
    await env.admin('clock', { advance: 601 });
    grantError(await exchange(client, e), 'invalid_grant');

    grantError(await exchange(client, { ...(await fresh()), grant: 'refresh_token' }), 'unsupported_grant_type');
    const json = await send(client.discovery.token_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grant_type: 'authorization_code' }),
    });
    expect(json.status).toBe(400);
    expect(json.body.error).toBe('invalid_request');
    expect((await send(client.discovery.token_endpoint)).status).toBe(405);
    const noToken = await send(client.discovery.userinfo_endpoint);
    expect(noToken.status).toBe(401);
    expect(noToken.headers['www-authenticate']).toMatch(/invalid_token/);
  });

  it('over https: the issuer is the https address, its certificate under the TEST CA (nothing else trusts it)', async () => {
    const client = await signInClient({}, { tls: true });
    expect(env.tls.url).toMatch(/^https:\/\/127\.0\.0\.1:\d+$/);
    expect(client.issuer).toBe(`${env.tls.url}/idp`);
    expect(client.discovery.issuer).toBe(client.issuer);
    await expect(send(`${client.issuer}/.well-known/openid-configuration`, { trustTestCa: false })).rejects.toThrow(
      /self[- ]signed|unable to verify|certificate/i,
    );
    const { tokens } = await signIn(client);
    const id = JSON.parse(Buffer.from(tokens.body.id_token.split('.')[1], 'base64url').toString('utf8'));
    expect(id.iss).toBe(client.issuer);
    // The certificate names localhost too, and the same mock answers the platform API over https.
    const port = new URL(env.tls.url).port;
    const viaName = await send(`https://localhost:${port}/__mock/healthz`);
    expect(viaName.status).toBe(200);
    // The CA is served for clients that cannot import it.
    const ca = await env.call('GET', '/__mock/tls/ca');
    expect(ca.text).toBe(testCaPem());
    expect(ca.headers.get('content-type')).toBe('application/x-pem-file');
  });

  it('takes the issuer from the configuration (its path prefixes the endpoints) and refuses one that is not a URL', async () => {
    const client = await readyClient({ ever_id: { issuer: 'https://ever-id.mock.test/idp/' } });
    expect(client.issuer).toBe('https://ever-id.mock.test/idp');
    expect(env.mock.everIdIssuer).toBe(client.issuer);
    // The discovery document names the configured issuer, wherever it is read from.
    const d = await send(`${env.url}/idp/.well-known/openid-configuration`);
    expect(d.body.issuer).toBe('https://ever-id.mock.test/idp');
    expect(d.body.token_endpoint).toBe('https://ever-id.mock.test/idp/oauth/v2/token');
    const token = await env.admin('person-token', {});
    expect(token.claims.iss).toBe('https://ever-id.mock.test/idp');
    for (const issuer of ['not a url', 'ftp://x.example/idp', 'https://x.example/idp?x=1'])
      expect(() => createMockPlatform({ config: { ever_id: { issuer } } }), issuer).toThrow(/ever_id\.issuer/);
  });
});

describe('the TEST CA', () => {
  it('is a P-256 CA certificate, self-signed with the key the public seed gives, valid 2026 to 2046', () => {
    const cert = new X509Certificate(testCaPem());
    expect(cert.ca).toBe(true);
    expect(cert.subject).toBe('CN=Ever mock platform TEST CA');
    expect(cert.issuer).toBe(cert.subject);
    expect(cert.validFromDate.toISOString()).toBe('2026-01-01T00:00:00.000Z');
    expect(cert.validToDate.toISOString()).toBe('2046-01-01T00:00:00.000Z');
    expect(cert.publicKey.asymmetricKeyDetails).toEqual({ namedCurve: 'prime256v1' });
    expect(cert.verify(createPublicKey(testCa().privateKey))).toBe(true);
    // Made again, it has another signature but the same fields and key.
    const again = new X509Certificate(makeTestCaCertificate());
    expect(again.publicKey.equals(cert.publicKey)).toBe(true);
    expect(again.serialNumber).toBe(cert.serialNumber);
  });

  it('issues a server certificate for the names and addresses given, followed by the CA', () => {
    const { cert, key } = serverCertificate({ dns: ['mock-platform', 'localhost'], ips: ['10.231.7.252', '::1'] });
    const [leafPem, caPem] = cert.split(/(?<=-----END CERTIFICATE-----\n)/);
    expect(caPem).toBe(testCaPem());
    const leaf = new X509Certificate(leafPem);
    const authority = new X509Certificate(caPem);
    expect(leaf.ca).toBe(false);
    expect(leaf.checkIssued(authority)).toBe(true);
    expect(leaf.verify(authority.publicKey)).toBe(true);
    expect(leaf.subjectAltName).toBe('DNS:mock-platform, DNS:localhost, IP Address:10.231.7.252, IP Address:0:0:0:0:0:0:0:1');
    expect(leaf.checkHost('mock-platform')).toBe('mock-platform');
    expect(leaf.checkIP('10.231.7.252')).toBe('10.231.7.252');
    expect(leaf.checkPrivateKey(createPrivateKey(key))).toBe(true);
  });

  it('signs for local and test names and private addresses only (its critical name constraints)', () => {
    expect(TEST_CA_PERMITS).toEqual({
      dns: ['localhost', 'mock-platform', 'test'],
      ips: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7'],
    });
    for (const yes of ['localhost', 'app.localhost', 'mock-platform', 'ever-id.mock.test', 'test', '[::1]', '127.0.0.1', '10.231.7.252'])
      expect(testCaPermits(yes), yes).toBe(true);
    for (const yes of ['172.16.0.1', '172.31.255.254', '192.168.1.36', '::1', 'fd00::1']) expect(testCaPermits(yes), yes).toBe(true);
    for (const no of ['example.com', 'api.gauzy.co', 'app.ever.co', 'evil-test', 'localhost.example.com', 'test.example', '*.test'])
      expect(testCaPermits(no), no).toBe(false);
    for (const no of ['8.8.8.8', '172.32.0.1', '169.254.1.1', '100.64.0.1', '2001:db8::1', '::ffff:10.0.0.1', ''])
      expect(testCaPermits(no), no).toBe(false);
    // The mock's own certificate leaves out what the CA may not sign; with nothing left, it is refused.
    const { cert } = serverCertificate({ dns: ['localhost', 'api.gauzy.co'], ips: ['8.8.8.8', '10.231.7.252'] });
    expect(new X509Certificate(cert).subjectAltName).toBe('DNS:localhost, IP Address:10.231.7.252');
    expect(() => serverCertificate({ dns: ['example.com'], ips: ['8.8.8.8'] })).toThrow(/signs for none/);
    const names = localNames(['10.231.7.252', '8.8.8.8', 'example.com', 'x.test']);
    expect(names.dns).toEqual(expect.arrayContaining(['localhost', 'mock-platform', 'x.test']));
    expect(names.ips).toEqual(expect.arrayContaining(['127.0.0.1', '::1', '10.231.7.252']));
    for (const n of [...names.dns, ...names.ips]) expect(testCaPermits(n), n).toBe(true);
  });

  it('cannot vouch for any other host: a certificate signed with its key for one fails in Node TLS, the CA the only trust anchor', async () => {
    // Anyone can sign with the TEST CA's key; what the CA permits verifies, nothing else does.
    expect(await handshake(forgedLeaf({ dns: ['localhost'] }), 'localhost')).toBeNull();
    expect(await handshake(forgedLeaf({ ips: ['127.0.0.1'] }), '127.0.0.1')).toBeNull();
    expect(await handshake(forgedLeaf({ ips: ['10.231.7.252'] }), '10.231.7.252')).toBeNull();
    for (const [leaf, target] of [
      [forgedLeaf({ dns: ['example.com'] }), 'example.com'],
      [forgedLeaf({ dns: ['api.gauzy.co'] }), 'api.gauzy.co'],
      [forgedLeaf({ dns: ['localhost', 'example.com'] }), 'localhost'],
      [forgedLeaf({ ips: ['8.8.8.8'] }), '8.8.8.8'],
      [forgedLeaf({ ips: ['2001:db8::1'] }), '2001:db8::1'],
    ])
      expect(await handshake(leaf, target), target).toBe('UNSPECIFIED: permitted subtree violation');
  });
});

describe('listenTls', () => {
  it('refuses an https issuer the TEST CA may not sign for; serves one it may', async () => {
    const refused = createMockPlatform({ config: { ever_id: { issuer: 'https://idp.example.org/idp' } } });
    await expect(refused.listenTls(0, '127.0.0.1')).rejects.toThrow(/ever_id\.issuer .*idp\.example\.org.*TEST CA may not sign/);
    expect(refused.tlsServer).toBeNull();
    const publicHost = createMockPlatform({ config: {} });
    await expect(publicHost.listenTls(0, '203.0.113.7')).rejects.toThrow(/203\.0\.113\.7, which the TEST CA may not sign/);
    // A plain-http issuer elsewhere is not the https listener's: its host is left out of the certificate.
    const mock = createMockPlatform({ config: { ever_id: { issuer: 'http://idp.example.org/idp' } } });
    env = mock;
    const { url } = await mock.listenTls(0, '127.0.0.1');
    expect((await send(`${url}/__mock/healthz`)).status).toBe(200);
    const leaf = new X509Certificate(await peerCertificate(url));
    expect(leaf.subjectAltName).toMatch(/^DNS:localhost, DNS:mock-platform, IP Address:127\.0\.0\.1/);
    expect(leaf.subjectAltName).not.toMatch(/example\.org/);
  });
});

/**
 * A leaf certificate for these names and addresses, signed with the TEST CA's key as anyone can
 * (its seed is public). Written here rather than by tls.mjs, which leaves out what the CA may not
 * sign for.
 */
function forgedLeaf({ dns = [], ips = [] }) {
  const tlv = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const n = body.length;
    return Buffer.concat([Buffer.from([tag, ...(n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff])]), body]);
  };
  const seq = (...parts) => tlv(0x30, ...parts);
  const oid = (hex) => tlv(0x06, Buffer.from(hex, 'hex'));
  const time = (ms) => tlv(0x17, Buffer.from(new Date(ms).toISOString().replace(/^\d\d|[-:T]|\.\d+/g, '')));
  const cn = (text) => seq(tlv(0x31, seq(oid('550403'), tlv(0x0c, Buffer.from(text)))));
  const ecdsaSha256 = seq(oid('2a8648ce3d040302'));
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const san = seq(...dns.map((d) => tlv(0x82, Buffer.from(d))), ...ips.map((ip) => tlv(0x87, ipBytes(ip))));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, randomBytes(8).fill(1, 0, 1)),
    ecdsaSha256,
    cn('Ever mock platform TEST CA'),
    seq(time(Date.now() - 86_400_000), time(Date.now() + 86_400_000)),
    cn(dns[0] ?? 'forged'),
    publicKey.export({ type: 'spki', format: 'der' }),
    tlv(0xa3, seq(seq(oid('551d11'), tlv(0x04, san)))),
  );
  const der = seq(tbs, ecdsaSha256, tlv(0x03, Buffer.from([0]), sign('sha256', tbs, testCa().privateKey)));
  const body = der
    .toString('base64')
    .match(/.{1,64}/g)
    .join('\n');
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`,
  };
}

/**
 * A TLS handshake with a server that presents this certificate, the TEST CA the client's only
 * trust anchor and `target` the host it checks the certificate for: null when it verifies, else
 * the error as `<code>: <message>` (Node has no code of its own for a name constraint OpenSSL
 * enforces: UNSPECIFIED).
 */
async function handshake({ key, cert }, target) {
  const sockets = new Set();
  const server = createTlsServer({ key, cert }, (s) => s.end());
  server.on('connection', (s) => sockets.add(s));
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve) => {
      const socket = tlsConnect(
        {
          host: '127.0.0.1',
          port: server.address().port,
          ca: testCaPem(),
          checkServerIdentity: (_, peer) => checkServerIdentity(target, peer),
        },
        () => {
          socket.end();
          resolve(null);
        },
      );
      socket.on('error', (e) => resolve(`${e.code}: ${e.message}`));
    });
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

/** The certificate (DER) the TLS server at this https URL presents, the TEST CA trusted alone. */
function peerCertificate(url) {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: u.hostname, port: Number(u.port), ca: testCaPem() }, () => {
      const { raw } = socket.getPeerCertificate();
      socket.end();
      resolve(raw);
    });
    socket.on('error', reject);
  });
}
