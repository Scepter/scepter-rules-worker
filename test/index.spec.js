import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, vi, afterEach } from 'vitest';
import worker from '../src';

afterEach(() => vi.restoreAllMocks());

/** Mock the upstream; returns the fetched URLs with their authorization header. */
function mock(body, init) {
	const seen = [];
	vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, i) => {
		seen.push([typeof input === 'string' ? input : input.url, new Headers(i && i.headers).get('authorization')]);
		if (body instanceof Error) throw body;
		return new Response(body, init);
	});
	return seen;
}

async function get(path, init) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(`https://any.test${path}`, init), env, ctx);
	const text = new TextDecoder().decode(await res.arrayBuffer());
	await waitOnExecutionContext(ctx);
	return { status: res.status, headers: res.headers, text };
}

describe('conversion', () => {
	it('classical list, every supported type, with a skipped summary', async () => {
		const seen = mock(
			[
				'\uFEFF# comment',
				'DOMAIN,Example.COM',
				'DOMAIN-SUFFIX,a.example.com\r',
				'DOMAIN-KEYWORD,goo',
				'DOMAIN-WILDCARD,*.x?.com',
				"DOMAIN-REGEX,^it's,(a|b)\\.com$",
				'IP-CIDR,10.0.0.0/8,no-resolve',
				'IP-CIDR6,2001:db8::/32',
				'PROCESS-NAME,foo',
				'DOMAIN,a..b',
			].join('\n'),
		);
		const r = await get('/a.com/1.list', { headers: { authorization: 'client' } });
		expect(r.status).toBe(200);
		expect(r.headers.get('content-type')).toBe('application/yaml; charset=utf-8');
		expect(r.headers.get('x-scepter-skipped')).toBe('PROCESS-NAME=1, invalid=1');
		expect(r.text).toBe(`# converted from https://a.com/1.list
# skipped 2: unsupported types: PROCESS-NAME x1; invalid values: 1 (first: line 10 DOMAIN,a..b: empty label)
rule-set-version: 1
entries:
  domain:
    - 'example.com'
    - '+.a.example.com'
  domain-keyword:
    - 'goo'
  domain-wildcard:
    - '*.x?.com'
  domain-regex:
    - '^it''s,(a|b)\\.com$'
  ip-cidr:
    - '10.0.0.0/8'
    - '2001:db8::/32'
`);
		// client headers are not forwarded
		expect(seen).toEqual([['https://a.com/1.list', null]]);
	});

	it('bare CIDR list', async () => {
		mock('\n# c, d\r\n1.0.0.0/8\r\n::1\n');
		const r = await get('/a.com/ip.txt');
		expect(r.status).toBe(200);
		expect(r.text).toContain("    - '1.0.0.0/8'\n    - '::1/128'\n");
	});

	it('keeps port and query, but not the query in the output', async () => {
		const seen = mock('DOMAIN,x.com');
		const r = await get('/a.com:8443/u/a%20b.list?token=t0k');
		expect(seen).toEqual([['https://a.com:8443/u/a%20b.list?token=t0k', null]]);
		expect(r.status).toBe(200);
		expect(r.text).not.toContain('t0k');
	});
});

describe('caching', () => {
	it('serves GET, HEAD and 304 from the edge cache', async () => {
		const seen = mock('DOMAIN,c.com');
		const first = await get('/a.com/cache.list');
		const etag = first.headers.get('etag');
		expect((await get('/a.com/cache.list')).text).toBe(first.text);
		const head = await get('/a.com/cache.list', { method: 'HEAD' });
		expect([head.status, head.text, head.headers.get('etag')]).toEqual([200, '', etag]);
		const same = await get('/a.com/cache.list', { headers: { 'if-none-match': `"x", ${etag}` } });
		expect([same.status, same.text]).toEqual([304, '']);
		expect(seen.length).toBe(1);
	});

	it('does not cache failures', async () => {
		mock('x', { status: 500 });
		expect((await get('/a.com/flaky.list')).status).toBe(502);
		vi.restoreAllMocks();
		mock('DOMAIN,c.com');
		expect((await get('/a.com/flaky.list')).status).toBe(200);
	});
});

describe('errors', () => {
	it.each(['/', '/a.com', '/a.com/', '/favicon.ico', '/rules/geo/a.yaml', '/1.2.3.4/a.list', '/localhost/a.list', '/u@a.com/x', '/any.test/a.com/1.list'])(
		'404 without fetching: %s',
		async (path) => {
			const seen = mock('DOMAIN,x.com');
			expect((await get(path)).status).toBe(404);
			expect(seen).toEqual([]);
		},
	);

	it.each([
		['upstream 404', 'x', { status: 404 }, 404],
		['partial content', 'DOMAIN,a.com', { status: 206 }, 502],
		['fetch failure', new Error('boom'), undefined, 502],
		['invalid UTF-8', new Uint8Array([0x44, 0x2c, 0xff, 0x0a]), undefined, 422],
		['no usable entries', 'PROCESS-NAME,a\nDOMAIN,a..b\n', undefined, 422],
		['too many regexes', Array.from({ length: 70 }, (_, i) => `DOMAIN-REGEX,r${i}`).join('\n'), undefined, 422],
		['a web page', '<html></html>', undefined, 422],
		['empty', '', undefined, 422],
	])('%s', async (_name, body, init, status) => {
		mock(body, init);
		expect((await get('/a.com/error.list')).status).toBe(status);
	});

	it('405', async () => {
		const seen = mock('DOMAIN,x.com');
		expect((await get('/a.com/1.list', { method: 'POST' })).status).toBe(405);
		expect(seen).toEqual([]);
	});

	it('stops reading an oversized body without content-length', async () => {
		let sent = 0;
		mock(new ReadableStream({
			pull(c) {
				sent++;
				c.enqueue(new Uint8Array(1024 * 1024).fill(10));
			},
		}));
		expect((await get('/a.com/big.list')).status).toBe(422);
		expect(sent).toBeLessThan(20);
	});
});
