// The Ever ID issuer (routes/ever-id.mjs): an installation's own sign-in client (row 14) signs a
// configured person in with the authorization code flow (PKCE, state, nonce), over plain http and
// over https under the TEST CA; the person it signed in is then linked (row 19) and resolved (row 22).
import { createHash, createPrivateKey, createPublicKey, randomBytes, verify, X509Certificate } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { afterEach, describe, expect, it } from 'vitest';
import { createMockPlatform } from '../src/server.mjs';
import { makeTestCaCertificate, serverCertificate, testCa, testCaPem } from '../src/tls.mjs';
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
});
