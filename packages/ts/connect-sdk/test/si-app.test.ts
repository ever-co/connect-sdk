import { describe, expect, it, vi } from 'vitest';
import { createEverPlatformClient, EgressRefusedError, ProblemError, RequestRefusedError, type SiAppPerson } from '../src/index';

const now = 1800000000;
const authority = { instanceToken: 'x'.repeat(48), apiUrl: 'https://si.example.invalid' };
const local = { local: { member_id: 'membership-a' } };
const ever = { ever_id: { iss: 'https://issuer.example.invalid', sub: 'person-a' } };
const ok = { token: 'opaque.test.token', api_url: authority.apiUrl, expires_at: now + 300 };

function fixture(body: unknown = ok, status = 200) {
  const fetch = vi.fn(async (_url: URL | RequestInfo, _options?: RequestInit) => new Response(JSON.stringify(body), { status }));
  const client = createEverPlatformClient({
    baseUrl: 'https://test.invalid/prefix',
    userAgentProduct: { product: 'works', version: '1.2.3' },
    fetch,
    now: () => now,
  });
  return { fetch, issue: client.instances.tenantLinks.siAppToken };
}

describe('tenant link SI app token', () => {
  it.each([local, ever])('posts only the mapped person and fixed scope', async (person) => {
    const { fetch, issue } = fixture();
    expect(await issue('link-a', person, authority)).toEqual(ok);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe('https://test.invalid/prefix/v1/instances/me/tenant-links/link-a/si-app-tokens');
    expect(options).toMatchObject({
      method: 'POST',
      redirect: 'manual',
      cache: 'no-store',
      headers: { authorization: `Bearer ${authority.instanceToken}` },
    });
    expect(JSON.parse(new TextDecoder().decode(options?.body as Uint8Array))).toEqual({ person, scopes: ['si:ask'] });
  });

  it('refuses untrusted input before a request', async () => {
    const { fetch, issue } = fixture();
    for (const link of ['', '..', 'link/other', 'link?query', 'http://test.invalid']) {
      await expect(issue(link, local, authority)).rejects.toBeInstanceOf(RequestRefusedError);
    }
    for (const person of [{ ...local, ...ever }, { local: { member_id: 'a', org: 'other' } }, { local: { member_id: '' } }]) {
      await expect(issue('link-a', person as SiAppPerson, authority)).rejects.toBeInstanceOf(RequestRefusedError);
    }
    await expect(issue('link-a', local, { ...authority, instanceToken: '' })).rejects.toBeInstanceOf(RequestRefusedError);
    await expect(issue('link-a', local, undefined as unknown as typeof authority)).rejects.toBeInstanceOf(RequestRefusedError);
    await expect(issue('link-a', local, { ...authority, apiUrl: 'http://untrusted.invalid' })).rejects.toBeInstanceOf(EgressRefusedError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('rejects unsolicited audiences, excessive lifetimes and malformed credentials', async () => {
    for (const patch of [
      { api_url: 'https://untrusted.invalid' },
      { expires_at: now + 301 },
      { expires_at: now },
      { token: 'invalid' },
      { added: 1 },
    ]) {
      const { issue } = fixture({ ...ok, ...patch });
      await expect(issue('link-a', local, authority)).rejects.toBeInstanceOf(ProblemError);
    }
  });

  it('never retries or discloses an error body', async () => {
    const { fetch, issue } = fixture({ detail: 'sensitive-reply' }, 401);
    await expect(issue('link-a', local, authority)).rejects.toThrow('Ever Platform answered 401 si_token_unavailable');
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
