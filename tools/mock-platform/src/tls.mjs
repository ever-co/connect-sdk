// The mock's TEST certificates for its https listener (the Ever ID issuer is served there, because
// the products refuse a plain-http issuer anywhere but the local machine).
//
// The TEST CA is an ECDSA P-256 key derived from a public seed, like every other TEST key (P-256,
// not Ed25519: browsers and some TLS stacks verify no Ed25519 certificate). Its certificate is the
// constant below, made once with makeTestCaCertificate() (an ECDSA signature differs on every run),
// so a harness, a product test or a container trusts the very same bytes without asking the
// running mock. The mock issues its server certificate under that CA when it starts listening: a
// P-256 key made for that run, for the names and addresses the mock answers on. No private key file
// exists anywhere. node:crypto has no certificate writer, so the DER is written here: only the
// fields a TLS client checks.
//
// Anyone can sign with the TEST CA's key (its seed is public), so the CA certificate carries
// critical name constraints: it signs for local and test names and private addresses only
// (TEST_CA_PERMITS). A client that checks them (OpenSSL and so Node, browsers, Windows) refuses a
// certificate under this CA for any other host, so trusting it cannot let a real host be
// impersonated. The mock's own certificate names only what the constraints permit.
import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  X509Certificate,
} from 'node:crypto';
import { isIPv4, isIPv6 } from 'node:net';
import { hostname, networkInterfaces } from 'node:os';
import { b64url, sha256 } from './crypto.mjs';

const CA_SEED_LABEL = 'ever-connect-sdk/test-tls-ca/1';
const CA_NAME = 'Ever mock platform TEST CA';
// 2026-01-01 to 2046-01-01.
const CA_NOT_BEFORE = new Date(Date.UTC(2026, 0, 1));
const CA_NOT_AFTER = new Date(Date.UTC(2046, 0, 1));

/**
 * What the TEST CA may sign for (its permitted subtrees; nothing else): a DNS name that is one of
 * `dns` or ends in `.<one of them>`, and an IP address in one of `ips` (loopback, the private IPv4
 * ranges, IPv6 loopback and unique local addresses).
 */
export const TEST_CA_PERMITS = Object.freeze({
  dns: Object.freeze(['localhost', 'mock-platform', 'test']),
  ips: Object.freeze(['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7']),
});

// The TEST CA certificate: makeTestCaCertificate() once, kept as it came out (testCa() checks it
// still names the key the seed gives and carries the name constraints of TEST_CA_PERMITS).
const TEST_CA_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIICPzCCAeSgAwIBAgIQC/DX17R8gqiIGV8MNMgIeTAKBggqhkjOPQQDAjAlMSMw
IQYDVQQDDBpFdmVyIG1vY2sgcGxhdGZvcm0gVEVTVCBDQTAeFw0yNjAxMDEwMDAw
MDBaFw00NjAxMDEwMDAwMDBaMCUxIzAhBgNVBAMMGkV2ZXIgbW9jayBwbGF0Zm9y
bSBURVNUIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0YVie7rFj8dh4PkI
rltuXDT/U8jNDDtmUgNKFBBrWyQyzngmkEAlQw+M71O1RSMpMnlL4VgwTnkk6uYs
Aml5GaOB9TCB8jAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjCBrwYD
VR0eAQH/BIGkMIGhoIGeMAuCCWxvY2FsaG9zdDAPgg1tb2NrLXBsYXRmb3JtMAaC
BHRlc3QwCocIfwAAAP8AAAAwCocICgAAAP8AAAAwCocIrBAAAP/wAAAwCocIwKgA
AP//AAAwIocgAAAAAAAAAAAAAAAAAAAAAf////////////////////8wIocg/AAA
AAAAAAAAAAAAAAAAAP4AAAAAAAAAAAAAAAAAAAAwHQYDVR0OBBYEFCJY7q7GDhK5
FIiLdFsHLNQdqcFGMAoGCCqGSM49BAMCA0kAMEYCIQDVJnrbELW2dWK+iYQ0oOsl
BH0r3XWk5ven9Fmp/1YSTQIhANOBj2X5cLdeQpA7C9MXGFVlZFJWvQnX5WmtZeEm
hlKU
-----END CERTIFICATE-----
`;

// DER, as much of it as a certificate needs.
function length(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...parts);
const explicit = (n, inner) => tlv(0xa0 | n, inner);
const octets = (bytes) => tlv(0x04, bytes);
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes);
const boolTrue = () => tlv(0x01, Buffer.from([0xff]));
const utf8 = (text) => tlv(0x0c, Buffer.from(text, 'utf8'));

/** A positive INTEGER from unsigned big-endian bytes. */
function integer(bytes) {
  let b = Buffer.from(bytes);
  while (b.length > 1 && b[0] === 0 && b[1] < 0x80) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted) {
  const [first, second, ...rest] = dotted.split('.').map(Number);
  const out = [first * 40 + second];
  for (const v of rest) {
    const chunk = [v & 0x7f];
    for (let x = Math.floor(v / 128); x > 0; x = Math.floor(x / 128)) chunk.unshift((x & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

/** UTCTime (the dates here are all before 2050). */
function time(date) {
  const s = date.toISOString();
  return tlv(0x17, Buffer.from(`${s.slice(2, 4)}${s.slice(5, 7)}${s.slice(8, 10)}${s.slice(11, 13)}${s.slice(14, 16)}${s.slice(17, 19)}Z`));
}

const name = (cn) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));
// ecdsa-with-SHA256: the CA signs every certificate with its P-256 key.
const ECDSA_SHA256 = () => seq(oid('1.2.840.10045.4.3.2'));
const extension = (id, critical, value) => seq(oid(id), ...(critical ? [boolTrue()] : []), octets(value));
const spkiOf = (key) => (key.type === 'public' ? key : createPublicKey(key)).export({ type: 'spki', format: 'der' });
const keyId = (spki) => sha256(spki).subarray(0, 20);
const positive = (bytes) => {
  const b = Buffer.from(bytes);
  b[0] &= 0x7f;
  if (b[0] === 0) b[0] = 1;
  return b;
};

/** The 4 or 16 bytes of an IP address (an IPv6 zone is dropped). */
export function ipBytes(address) {
  if (isIPv4(address)) return Buffer.from(address.split('.').map(Number));
  const plain = address.split('%')[0];
  if (!isIPv6(plain)) throw new Error(`not an IP address: ${address}`);
  let text = plain;
  let tail = [];
  const v4 = /:(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (v4) {
    const b = ipBytes(v4[1]);
    tail = [((b[0] << 8) | b[1]).toString(16), ((b[2] << 8) | b[3]).toString(16)];
    text = text.slice(0, -v4[1].length - 1);
  }
  const [head, rest] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = [...(rest === undefined ? [] : rest ? rest.split(':') : []), ...tail];
  const groups = rest === undefined ? [...left, ...right] : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return Buffer.from(groups.flatMap((g) => [Number.parseInt(g, 16) >> 8, Number.parseInt(g, 16) & 0xff]));
}

/** The mask of a prefix length, over `length` bytes. */
const prefixMask = (bits, length) =>
  Buffer.from(Array.from({ length }, (_, i) => (0xff << (8 - Math.min(8, Math.max(0, bits - 8 * i)))) & 0xff));

const PERMITTED_RANGES = TEST_CA_PERMITS.ips.map((cidr) => {
  const [address, bits] = cidr.split('/');
  const base = ipBytes(address);
  return { base, mask: prefixMask(Number(bits), base.length) };
});

/**
 * Whether the TEST CA may sign for this DNS name or IP address (TEST_CA_PERMITS): whether a
 * certificate under it that names it can verify at all.
 */
export function testCaPermits(nameOrAddress) {
  const value = String(nameOrAddress ?? '')
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '')
    .toLowerCase();
  const plain = value.split('%')[0];
  if (isIPv4(plain) || isIPv6(plain)) {
    const bytes = ipBytes(plain);
    return PERMITTED_RANGES.some(
      ({ base, mask }) => base.length === bytes.length && bytes.every((b, i) => (b & mask[i]) === (base[i] & mask[i])),
    );
  }
  return DNS_NAME.test(value) && TEST_CA_PERMITS.dns.some((d) => value === d || value.endsWith(`.${d}`));
}

/** The TEST CA's NameConstraints: TEST_CA_PERMITS as its permitted subtrees, no excluded ones. */
const nameConstraints = () =>
  seq(
    tlv(
      0xa0,
      ...TEST_CA_PERMITS.dns.map((d) => seq(tlv(0x82, Buffer.from(d, 'ascii')))),
      ...PERMITTED_RANGES.map(({ base, mask }) => seq(tlv(0x87, Buffer.concat([base, mask])))),
    ),
  );
const nameConstraintsExtension = () => extension('2.5.29.30', true, nameConstraints());

function certificate({ serial, issuer, subject, notBefore, notAfter, spki, extensions, signer }) {
  const tbs = seq(
    explicit(0, integer(Buffer.from([2]))),
    integer(serial),
    ECDSA_SHA256(),
    name(issuer),
    seq(time(notBefore), time(notAfter)),
    name(subject),
    spki,
    explicit(3, seq(...extensions)),
  );
  return seq(tbs, ECDSA_SHA256(), bits(sign('sha256', tbs, signer)));
}

/** PEM text of DER bytes. */
export function pem(der, label = 'CERTIFICATE') {
  const lines = Buffer.from(der)
    .toString('base64')
    .match(/.{1,64}/g);
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

// The order of the P-256 group.
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** The TEST CA's P-256 private key: the scalar the public seed gives (1 to n-1). */
function caPrivateKey() {
  const d = (BigInt(`0x${sha256(CA_SEED_LABEL).toString('hex')}`) % (P256_N - 1n)) + 1n;
  const dBytes = Buffer.from(d.toString(16).padStart(64, '0'), 'hex');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(dBytes);
  const point = ecdh.getPublicKey(null, 'uncompressed');
  return createPrivateKey({
    key: { kty: 'EC', crv: 'P-256', d: b64url(dBytes), x: b64url(point.subarray(1, 33)), y: b64url(point.subarray(33)) },
    format: 'jwk',
  });
}

/**
 * A new certificate of the TEST CA (self-signed, the same fields every time, another ECDSA
 * signature): what TEST_CA_CERTIFICATE was made with.
 */
export function makeTestCaCertificate() {
  const privateKey = caPrivateKey();
  const spki = spkiOf(privateKey);
  const der = certificate({
    serial: positive(sha256(`${CA_SEED_LABEL}/serial`).subarray(0, 16)),
    issuer: CA_NAME,
    subject: CA_NAME,
    notBefore: CA_NOT_BEFORE,
    notAfter: CA_NOT_AFTER,
    spki,
    extensions: [
      extension('2.5.29.19', true, seq(boolTrue())),
      // keyCertSign and cRLSign.
      extension('2.5.29.15', true, bits(Buffer.from([0x06]), 1)),
      // Critical: a client that cannot check them refuses the CA rather than ignore them.
      nameConstraintsExtension(),
      extension('2.5.29.14', false, octets(keyId(spki))),
    ],
    signer: privateKey,
  });
  return pem(der);
}

let ca = null;

/** The TEST CA: {privateKey, der, pem, keyId}. The same certificate everywhere. */
export function testCa() {
  if (ca) return ca;
  const privateKey = caPrivateKey();
  const cert = new X509Certificate(TEST_CA_CERTIFICATE);
  if (!cert.publicKey.equals(createPublicKey(privateKey)))
    throw new Error('TEST_CA_CERTIFICATE does not name the TEST CA key: make it again');
  if (!cert.raw.includes(nameConstraintsExtension()))
    throw new Error('TEST_CA_CERTIFICATE does not carry the name constraints of TEST_CA_PERMITS: make it again');
  ca = { privateKey, der: cert.raw, pem: TEST_CA_CERTIFICATE, keyId: keyId(spkiOf(privateKey)) };
  return ca;
}

/** The TEST CA certificate as PEM: what a client trusts (NODE_EXTRA_CA_CERTS, `ca`) to reach the mock over https. */
export const testCaPem = () => testCa().pem;

const DNS_NAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

/**
 * The names and addresses the mock answers on that the TEST CA may sign for: the loopback names,
 * `mock-platform` (its name in a compose file), this machine's hostname and addresses, and any
 * extra ones (the configured issuer's host), each only if TEST_CA_PERMITS allows it (a public
 * address or another hostname is left out).
 */
export function localNames(extra = []) {
  const dns = new Set(['localhost', 'mock-platform']);
  const ips = new Set(['127.0.0.1', '::1']);
  const add = (raw) => {
    const value = String(raw ?? '')
      .replace(/^\[|\]$/g, '')
      .toLowerCase();
    if (!value || value === '0.0.0.0' || value === '::' || !testCaPermits(value)) return;
    if (isIPv4(value) || isIPv6(value.split('%')[0])) ips.add(value.split('%')[0]);
    else dns.add(value);
  };
  add(hostname());
  for (const list of Object.values(networkInterfaces())) for (const a of list ?? []) if (!a.address.startsWith('fe80')) add(a.address);
  for (const e of extra) add(e);
  return { dns: [...dns], ips: [...ips] };
}

/**
 * A server certificate under the TEST CA for these names and addresses, those TEST_CA_PERMITS
 * allows (the others are left out: no client would accept a certificate naming them), with a
 * P-256 key made for it: {key, cert} as PEM (the certificate followed by the CA's), ready for
 * `https.createServer`. Valid from a day ago for 397 days, on the real clock (TLS clients check
 * the real clock).
 */
export function serverCertificate({ dns: names = [], ips: addresses = [], now = Date.now() } = {}) {
  const dns = names.filter(testCaPermits);
  const ips = addresses.filter(testCaPermits);
  if (dns.length + ips.length === 0)
    throw new Error(
      `the TEST CA signs for none of the names and addresses given (only ${[...TEST_CA_PERMITS.dns, ...TEST_CA_PERMITS.ips].join(', ')})`,
    );
  const authority = testCa();
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = spkiOf(publicKey);
  const san = seq(...dns.map((n) => tlv(0x82, Buffer.from(n, 'ascii'))), ...ips.map((ip) => tlv(0x87, ipBytes(ip))));
  const der = certificate({
    serial: positive(randomBytes(16)),
    issuer: CA_NAME,
    subject: dns[0] ?? 'mock-platform',
    notBefore: new Date(now - 86_400_000),
    notAfter: new Date(now + 397 * 86_400_000),
    spki,
    extensions: [
      extension('2.5.29.19', true, seq()),
      // digitalSignature.
      extension('2.5.29.15', true, bits(Buffer.from([0x80]), 7)),
      // serverAuth.
      extension('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),
      extension('2.5.29.17', false, san),
      extension('2.5.29.14', false, octets(keyId(spki))),
      extension('2.5.29.35', false, seq(tlv(0x80, authority.keyId))),
    ],
    signer: authority.privateKey,
  });
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert: `${pem(der)}${authority.pem}` };
}

/** SHA-256 fingerprint of the TEST CA (hex, colon-separated), for logs. */
export const testCaFingerprint = () => createHash('sha256').update(testCa().der).digest('hex').toUpperCase().match(/../g).join(':');
