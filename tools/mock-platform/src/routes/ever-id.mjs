// The Ever ID issuer: OpenID Connect for the sign-in client an installation asks for (row 14), so a
// product signs a configured person in through its own client, as on Ever Platform, with nothing
// outside the mock. Served at ZITADEL's paths under the issuer (`<issuer>/oauth/v2/authorize`, ...):
// discovery, authorization, token, keys and userinfo.
//
// - Authorization has no sign-in page: the configured person (the first, or the one `login_hint`
//   names by subject or e-mail) signs in and consents at once, so every authorization is a fresh
//   sign-in (`auth_time` is now, whatever `prompt` and `max_age` ask). The client must be a ready
//   sign-in client of an active installation and `redirect_uri` exactly the one it registered
//   (else 400, no redirect); `response_type=code`, `openid` in the scope and PKCE with S256 only
//   (a challenge is optional; one that is sent is enforced), `state` and `nonce` carried through.
// - Token: `authorization_code` only, the client's secret by HTTP Basic (`client_secret_basic`, the
//   id and secret form-encoded) or in the body (`client_secret_post`); the code once, within 600 s,
//   with the same `redirect_uri` and the PKCE verifier. It answers an ID token (EdDSA, signed with
//   the TEST identity key it publishes) and an access token: a person token, as the platform's
//   person routes take it (azp is the client). The ID token carries the person's e-mail (verified)
//   and name, and none of the platform's `urn:ever:*` claims: a product asks the platform about
//   the identity (`POST /v1/identity/resolve`, row 22).
// - Errors are OAuth errors (`{error, error_description}`), not problem documents.
//
// These are sign-in calls, not Ever Platform API calls: they have no outbound-call row and are not
// in the call record (`GET /__mock/state` lists the sign-ins under `ever_id`). No refresh tokens,
// no end-session endpoint: the products sign in without them.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { b64url, sha256, signJws, verifyJws } from '../crypto.mjs';
import { testKey } from '../keys.mjs';
import { personTokenClaims, signPersonToken } from './person.mjs';

const PATHS = {
  '/.well-known/openid-configuration': 'discovery',
  '/oauth/v2/authorize': 'authorize',
  '/oauth/v2/token': 'token',
  '/oauth/v2/keys': 'keys',
  '/oidc/v1/userinfo': 'userinfo',
};

const METHODS = { discovery: ['GET'], keys: ['GET'], authorize: ['GET', 'POST'], token: ['POST'], userinfo: ['GET', 'POST'] };

/** How long an authorization code may wait for its exchange, seconds. */
export const CODE_TTL_S = 600;
/** The lifetime of an ID token, seconds (the access token lives as long as a person token, 900 s). */
export const ID_TOKEN_TTL_S = 3600;

const CLIENT_ID = /^inst-([0-9A-HJKMNP-TV-Z]{26})$/;

/** The Ever ID route a path names under the issuer, or null. */
export function everIdRoute(pathname, issuer) {
  const prefix = new URL(issuer).pathname.replace(/\/+$/, '');
  if (!pathname.startsWith(`${prefix}/`)) return null;
  return PATHS[pathname.slice(prefix.length)] ?? null;
}

/** The discovery document: every endpoint on the issuer's own origin. */
export function discoveryDocument(issuer) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/v2/authorize`,
    token_endpoint: `${issuer}/oauth/v2/token`,
    userinfo_endpoint: `${issuer}/oidc/v1/userinfo`,
    jwks_uri: `${issuer}/oauth/v2/keys`,
    scopes_supported: ['openid', 'profile', 'email'],
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['EdDSA'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    claims_supported: ['iss', 'sub', 'aud', 'azp', 'exp', 'iat', 'auth_time', 'nonce', 'sid', 'email', 'email_verified', 'name'],
  };
}

const json = (status, body, headers = {}) => ({ status, body, headers: { pragma: 'no-cache', ...headers } });
const oauthError = (status, error, description, headers = {}) =>
  json(status, { error, ...(description ? { error_description: description } : {}) }, headers);

/** The ready sign-in client of an active installation that `clientId` names, or null. */
function clientOf(state, clientId) {
  const m = CLIENT_ID.exec(typeof clientId === 'string' ? clientId : '');
  const instance = m ? state.instances.get(m[1]) : null;
  if (instance?.status !== 'active' || instance.oidc?.status !== 'ready') return null;
  return { instance, client: instance.oidc, clientId: `inst-${instance.id}` };
}

/** The person a sign-in is for: the one `login_hint` names (subject or e-mail), else the first. */
function personFor(state, hint) {
  const people = state.config.people;
  if (!hint) return people[0] ?? null;
  return people.find((p) => p.subject === hint || emailOf(p) === hint.toLowerCase()) ?? null;
}

const emailOf = (person) => String(person.email ?? `ever-id.${person.subject}@example.com`).toLowerCase();

/** The profile claims the granted scopes reach. */
function profile(person, scopes) {
  const out = {};
  if (scopes.includes('email')) Object.assign(out, { email: emailOf(person), email_verified: true });
  if (scopes.includes('profile')) out.name = person.name ?? 'Ever ID user';
  return out;
}

function sameSecret(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length === y.length && timingSafeEqual(x, y);
}

/** The value of an `application/x-www-form-urlencoded` field, or null when it cannot be decoded. */
function formDecode(text) {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    return null;
  }
}

/** The client's id and secret: HTTP Basic, else the body; {error} when both or neither. */
function credentials(authorization, form) {
  const basic = typeof authorization === 'string' ? /^Basic\s+(\S+)$/i.exec(authorization) : null;
  if (basic) {
    if (form.has('client_secret')) return { error: 'the client authenticates once: HTTP Basic or the body, not both' };
    const text = Buffer.from(basic[1], 'base64').toString('utf8');
    const i = text.indexOf(':');
    if (i < 0) return { error: 'HTTP Basic carries the client id and secret' };
    return { id: formDecode(text.slice(0, i)), secret: formDecode(text.slice(i + 1)) };
  }
  if (form.has('client_id') && form.has('client_secret')) return { id: form.get('client_id'), secret: form.get('client_secret') };
  return { error: 'no client authentication' };
}

/**
 * The redirect back to the client: `redirect_uri` with the answer and the request's `state` added
 * to its query (a query it has is kept, RFC 6749 section 3.1.2).
 */
function back(redirectUri, answer, state) {
  const location = new URL(redirectUri);
  for (const [k, v] of Object.entries({ ...answer, ...(state ? { state } : {}) })) location.searchParams.set(k, v);
  return { status: 302, body: undefined, headers: { location: location.href } };
}

function authorize({ state, params }) {
  const found = clientOf(state, params.get('client_id'));
  if (!found) return oauthError(400, 'invalid_client', 'no ready sign-in client of an active installation has this client_id');
  const redirectUri = params.get('redirect_uri');
  if (redirectUri !== found.client.redirect_uri)
    return oauthError(400, 'invalid_request', 'redirect_uri is not exactly the one this client registered');
  const st = params.get('state');
  if (params.get('response_type') !== 'code') return back(redirectUri, { error: 'unsupported_response_type' }, st);
  const scopes = (params.get('scope') ?? '').split(' ').filter(Boolean);
  if (!scopes.includes('openid')) return back(redirectUri, { error: 'invalid_scope', error_description: 'openid is required' }, st);
  const challenge = params.get('code_challenge');
  if (challenge !== null && (params.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)))
    return back(redirectUri, { error: 'invalid_request', error_description: 'PKCE takes an S256 challenge only' }, st);
  const person = personFor(state, params.get('login_hint'));
  if (!person) return back(redirectUri, { error: 'access_denied', error_description: 'no configured person signs in here' }, st);
  const code = b64url(randomBytes(32));
  const now = state.now();
  state.everId.codes.set(code, {
    client_id: found.clientId,
    instance_id: found.instance.id,
    redirect_uri: redirectUri,
    subject: person.subject,
    scope: scopes.join(' '),
    nonce: params.get('nonce'),
    challenge,
    auth_time: now,
    sid: b64url(randomBytes(16)),
    expires_at: now + CODE_TTL_S,
  });
  return back(redirectUri, { code }, st);
}

function token({ state, issuer, headers, raw }) {
  if (!String(headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded'))
    return oauthError(400, 'invalid_request', 'the body is application/x-www-form-urlencoded');
  const form = new URLSearchParams(raw.toString('utf8'));
  const creds = credentials(headers.authorization, form);
  if (creds.error) return oauthError(401, 'invalid_client', creds.error, { 'www-authenticate': 'Basic realm="ever-id"' });
  const found = clientOf(state, creds.id);
  if (!found || !sameSecret(creds.secret, found.client.secret))
    return oauthError(401, 'invalid_client', 'unknown client or wrong secret', { 'www-authenticate': 'Basic realm="ever-id"' });
  if (form.get('grant_type') !== 'authorization_code')
    return oauthError(400, 'unsupported_grant_type', 'authorization_code is the only grant here');
  const now = state.now();
  const code = state.everId.codes.get(form.get('code') ?? '');
  // A code is exchanged once: the client it was issued to spends it with any attempt.
  if (!code || code.client_id !== found.clientId) return oauthError(400, 'invalid_grant', 'unknown or spent code');
  state.everId.codes.delete(form.get('code'));
  if (code.expires_at <= now) return oauthError(400, 'invalid_grant', 'the code expired');
  if (form.get('redirect_uri') !== code.redirect_uri)
    return oauthError(400, 'invalid_grant', 'redirect_uri differs from the authorization request');
  const verifier = form.get('code_verifier');
  if (code.challenge !== null) {
    if (!verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || b64url(sha256(verifier)) !== code.challenge)
      return oauthError(400, 'invalid_grant', 'the PKCE verifier does not match the challenge');
  } else if (verifier !== null) return oauthError(400, 'invalid_grant', 'a PKCE verifier for an authorization made without a challenge');
  const person = state.config.people.find((p) => p.subject === code.subject);
  if (!person) return oauthError(400, 'invalid_grant', 'the person is no longer configured');
  const scopes = code.scope.split(' ');
  const identity = testKey('identity');
  const idToken = signJws(
    identity.privateKey,
    { kid: identity.kid, typ: 'JWT' },
    {
      iss: issuer,
      sub: person.subject,
      aud: [found.clientId],
      azp: found.clientId,
      iat: now,
      exp: now + ID_TOKEN_TTL_S,
      auth_time: code.auth_time,
      ...(code.nonce ? { nonce: code.nonce } : {}),
      sid: code.sid,
      ...profile(person, scopes),
    },
  );
  const access = personTokenClaims(state, { issuer, person, azp: found.clientId, authTime: code.auth_time, scope: code.scope });
  state.everId.signIns.push({ instance_id: found.instance.id, client_id: found.clientId, subject: person.subject, at: now });
  return json(200, {
    access_token: signPersonToken(access),
    token_type: 'Bearer',
    expires_in: access.exp - now,
    id_token: idToken,
    scope: code.scope,
  });
}

function userinfo({ state, issuer, headers }) {
  const bearer = typeof headers.authorization === 'string' ? /^Bearer\s+(\S+)$/i.exec(headers.authorization)?.[1] : null;
  const decoded = bearer ? verifyJws(bearer, testKey('identity').x, { typ: 'JWT' }) : null;
  const claims = decoded?.payload;
  if (!claims || claims.iss !== issuer || !Number.isInteger(claims.exp) || claims.exp <= state.now())
    return oauthError(401, 'invalid_token', 'no valid access token of this issuer', { 'www-authenticate': 'Bearer error="invalid_token"' });
  const person = state.config.people.find((p) => p.subject === claims.sub);
  const scopes = String(claims.scope ?? 'openid profile email').split(' ');
  return json(200, { sub: claims.sub, ...(person ? profile(person, scopes) : {}) });
}

/**
 * Answers one Ever ID route: {status, body, headers}. `raw` is the request body; the authorization
 * request's parameters come from the query (GET) or a form body (POST).
 */
export function everIdHandle(route, { state, issuer, method, query, headers, raw }) {
  if (!METHODS[route].includes(method))
    return oauthError(405, 'invalid_request', `${method} is not served here`, { allow: METHODS[route].join(', ') });
  switch (route) {
    case 'discovery':
      return json(200, discoveryDocument(issuer), { 'cache-control': 'public, max-age=60' });
    case 'keys':
      return json(200, { keys: [testKey('identity').publicJwk] }, { 'cache-control': 'public, max-age=60' });
    case 'authorize':
      return authorize({ state, params: method === 'POST' ? new URLSearchParams(raw.toString('utf8')) : query });
    case 'token':
      return token({ state, issuer, headers, raw });
    default:
      return userinfo({ state, issuer, headers });
  }
}
