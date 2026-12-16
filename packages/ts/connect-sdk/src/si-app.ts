import { randomUUID } from 'node:crypto';
import { ROWS, type SiAppPerson, type SiAppToken } from '@ever-co/connect-contracts';
import { ProblemError, RequestRefusedError } from './errors';
import { checkBaseUrl, send, type TransportConfig } from './transport';

/** Supplied only by the installation's trusted server. Never read either field from the member request. */
export interface SiAppAuthority {
  readonly instanceToken: string;
  readonly apiUrl: string;
}

interface Context {
  readonly transport: TransportConfig;
  readonly now: () => number;
  readonly timeoutMs: number;
  readonly userAgent: string;
}

function identifier(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9._-]{1,160}$/.test(value) && value !== '.' && value !== '..';
}

function exact(value: unknown, fields: string[]): boolean {
  return (
    !!value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((k) => Object.hasOwn(value, k))
  );
}

function origin(value: string) {
  if (typeof value !== 'string' || value.length > 2048 || value.trim() !== value) throw new RequestRefusedError('invalid_parameter');
  checkBaseUrl(value);
  return value;
}

function mapped(person: SiAppPerson): SiAppPerson {
  if (exact(person, ['local']) && exact(person.local, ['member_id']) && identifier(person.local?.member_id)) {
    return { local: { member_id: person.local.member_id } };
  }
  if (exact(person, ['ever_id']) && exact(person.ever_id, ['iss', 'sub']) && identifier(person.ever_id?.sub)) {
    return { ever_id: { iss: origin(person.ever_id.iss), sub: person.ever_id.sub } };
  }
  throw new RequestRefusedError('invalid_body');
}

function installation(value: unknown): SiAppAuthority {
  if (!value || typeof value !== 'object' || !('instanceToken' in value) || !('apiUrl' in value)) {
    throw new RequestRefusedError('invalid_parameter');
  }
  const { instanceToken, apiUrl } = value;
  if (typeof instanceToken !== 'string' || !/^[\x21-\x7e]{32,4096}$/.test(instanceToken) || typeof apiUrl !== 'string') {
    throw new RequestRefusedError('invalid_parameter');
  }
  return { instanceToken, apiUrl: origin(apiUrl) };
}

function signedToken(token: unknown): boolean {
  return typeof token === 'string' && token.length <= 16384 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token);
}

function parseReply(body: Uint8Array, audience: string, now: number): SiAppToken {
  let result: SiAppToken;
  try {
    result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new ProblemError(200, 'invalid_si_token');
  }
  if (
    !exact(result, ['api_url', 'expires_at', 'token']) ||
    result.api_url !== audience ||
    !Number.isSafeInteger(result.expires_at) ||
    result.expires_at <= now ||
    result.expires_at > now + 300 ||
    !signedToken(result.token)
  ) {
    throw new ProblemError(200, 'invalid_si_token');
  }
  return result;
}

export async function issueSiAppToken(ctx: Context, link: string, person: SiAppPerson, authority: SiAppAuthority): Promise<SiAppToken> {
  const operation = ROWS.find((row) => row.row === 39)?.endpoints.find((op) => op.operation_id === 'instanceIssueSiAppToken');
  if (operation?.method !== 'POST' || !identifier(link)) throw new RequestRefusedError('invalid_parameter');
  const { instanceToken: bearer, apiUrl: audience } = installation(authority);
  const response = await send(ctx.transport, {
    method: operation.method,
    path: operation.path.replace('{link}', link),
    headers: {
      authorization: `Bearer ${bearer}`,
      'content-type': 'application/json',
      'user-agent': ctx.userAgent,
      'x-request-id': randomUUID(),
    },
    body: new TextEncoder().encode(JSON.stringify({ person: mapped(person), scopes: ['si:ask'] })),
    timeoutMs: ctx.timeoutMs,
    maxResponseBytes: 32 * 1024,
  });
  // An upstream failure may contain sensitive response data. Do not copy it into an exception.
  if (response.status !== 200) throw new ProblemError(response.status, 'si_token_unavailable');
  return parseReply(response.body, audience, ctx.now());
}
