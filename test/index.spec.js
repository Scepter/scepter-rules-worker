import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, vi, afterEach } from 'vitest';
import worker from '../src';
import legacy from './legacy-worker.js';
import cnSite from './fixtures/geo_geosite_classical_cn.list?raw';
import cnIp from './fixtures/geo_geoip_classical_cn.list?raw';
import asn from './fixtures/asn_AS13335.list?raw';

const enc = new TextEncoder();
const MIXED = [
	'﻿# comment',
	'DOMAIN,Example.COM',
	'DOMAIN-SUFFIX,a.example.com\r',
	'DOMAIN-KEYWORD,goo',
	'DOMAIN-WILDCARD,*.x?.com',
	"DOMAIN-REGEX,^it's,(a|b)\\.com$",
	'IP-CIDR,10.0.0.0/8,no-resolve',
	'IP-CIDR6,2001:db8::/32',
	'PROCESS-NAME,foo',
	'GEOIP,CN',
	'DOMAIN-ſUFFIX,s.com',
	'DOMAIN,exämple.com',
	'B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀B😀,x',
	'DOMAIN,a..b',
].join('\n');

/** upstream path -> body (string | Uint8Array) or HTTP status */
let upstream = new Map();
afterEach(() => vi.restoreAllMocks());
function mockUpstream() {
	vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
		const url = new URL(typeof input === 'string' ? input : input.url);
		const path = url.pathname.replace(/^\/MetaCubeX\/meta-rules-dat\/meta/, '');
		const v = upstream.get(path);
		if (v === undefined) return new Response('nf', { status: 404 });
		if (typeof v === 'number') return new Response('x', { status: v });
		if (v instanceof Error) throw v;
		return new Response(v, { status: 200 });
	});
}

let seq = 0;
async function call(w, host, path, init = {}) {
	const ctx = createExecutionContext();
	const res = await w.fetch(new Request(`https://${host}${path}?n=${seq}`, init), env, ctx);
	await waitOnExecutionContext(ctx);
	const body = new Uint8Array(await res.arrayBuffer());
	return { status: res.status, headers: [...res.headers].sort(), body };
}

async function both(path, init) {
	seq++;
	const a = await call(legacy, 'legacy.test', path, init);
	const b = await call(worker, 'wasm.test', path, init);
	return [a, b];
}

function same([a, b]) {
	expect(b.status).toBe(a.status);
	expect(b.headers).toEqual(a.headers);
	expect(b.body.length).toBe(a.body.length);
	expect(Buffer.from(b.body).equals(Buffer.from(a.body))).toBe(true);
	return b;
}

describe('scepter conversion matches the JS worker', () => {
	it.each([
		['/rules/geo/geosite/scepter/cn.yaml', '/geo/geosite/classical/cn.list', cnSite],
		['/rules/geo/geoip/scepter/cn.yaml', '/geo/geoip/classical/cn.list', cnIp],
		['/rules/asn/scepter/AS13335.yaml', '/asn/AS13335.list', asn],
		['/rules/geo-lite/geosite/scepter/mixed.yaml', '/geo-lite/geosite/classical/mixed.list', MIXED],
	])('GET %s', async (path, up, body) => {
		upstream = new Map([[up, body]]);
		mockUpstream();
		const r = same(await both(path));
		expect(r.status).toBe(200);
	});

	it('skipped header and comment', async () => {
		upstream = new Map([['/geo/geosite/classical/m.list', MIXED]]);
		mockUpstream();
		const r = same(await both('/rules/geo/geosite/scepter/m.yaml'));
		expect(r.headers.find(([k]) => k === 'x-scepter-skipped')).toBeTruthy();
	});

	it('HEAD and If-None-Match', async () => {
		upstream = new Map([['/geo/geosite/classical/m.list', MIXED]]);
		mockUpstream();
		same(await both("/rules/geo/geosite/scepter/m.yaml", { method: "HEAD" }));
		const [, b] = await both("/rules/geo/geosite/scepter/m.yaml");
		const etag = b.headers.find(([k]) => k === 'etag')[1];
		const r = same(await both('/rules/geo/geosite/scepter/m.yaml', { headers: { 'if-none-match': `"x", ${etag}` } }));
		expect(r.status).toBe(304);
	});

	it.each([
		['invalid UTF-8', new Uint8Array([0x44, 0x2c, 0xff, 0x0a])],
		['no usable entries', 'PROCESS-NAME,a\nDOMAIN,a..b\n'],
		['too many regexes', Array.from({ length: 70 }, (_, i) => `DOMAIN-REGEX,r${i}`).join('\n')],
		['empty', ''],
	])('422: %s', async (_name, body) => {
		upstream = new Map([['/geo/geosite/classical/e.list', body]]);
		mockUpstream();
		const r = same(await both('/rules/geo/geosite/scepter/e.yaml'));
		expect(r.status).toBe(422);
	});

	it('404, 502 and 405', async () => {
		upstream = new Map([['/geo/geosite/classical/s.list', 500], ['/geo/geosite/classical/t.list', new Error('boom')]]);
		mockUpstream();
		expect(same(await both('/rules/geo/geosite/scepter/none.yaml')).status).toBe(404);
		expect(same(await both('/rules/geo/geosite/scepter/s.yaml')).status).toBe(502);
		expect(same(await both('/rules/geo/geosite/scepter/t.yaml')).status).toBe(502);
		expect(same(await both('/rules/geo/geosite/scepter/s.yaml', { method: 'POST' })).status).toBe(405);
	});

	it('serves the converted body from the edge cache', async () => {
		upstream = new Map([['/geo/geosite/classical/c.list', 'DOMAIN,c.com']]);
		mockUpstream();
		const ctx = createExecutionContext();
		const url = 'https://wasm.test/rules/geo/geosite/scepter/c.yaml?cache';
		await worker.fetch(new Request(url), env, ctx);
		await waitOnExecutionContext(ctx);
		upstream = new Map();
		const res = await worker.fetch(new Request(url), env, createExecutionContext());
		expect(res.status).toBe(200);
		expect(await res.text()).toContain("    - 'c.com'");
	});
});

describe('GH_TOKEN', () => {
	it('is only sent to raw.githubusercontent.com', async () => {
		const seen = [];
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
			seen.push([new URL(typeof input === 'string' ? input : input.url).host, new Headers(init && init.headers).get('authorization')]);
			return new Response('DOMAIN,a.com', { status: 200 });
		});
		const e = { ...env, GH_TOKEN: 'secret' };
		await worker.fetch(new Request('https://w.test/rules/geo/geosite/classical/a.list'), e, createExecutionContext());
		await worker.fetch(new Request('https://w.test/rules/https://raw.githubusercontent.com.evil.example/x.list'), e, createExecutionContext());
		expect(seen).toEqual([
			['raw.githubusercontent.com', 'token secret'],
			['raw.githubusercontent.com.evil.example', null],
		]);
	});
});
