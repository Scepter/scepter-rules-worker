/**
 * Cloudflare Worker: `/<host>[:port]/<path>[?query]` fetches that list over
 * HTTPS and converts it to a Scepter rule-set file (docs/design/rule-set.md,
 * sections 3 and 10). Everything else is 404. The conversion itself is Rust
 * compiled to wasm (conv/, see ./conv.js).
 */
import { convertToScepter } from './conv.js';

const CACHE_CONTROL = 'public, max-age=300, s-maxage=3600';
// larger lists are not converted (the output limit is 8 MiB anyway)
const UPSTREAM_LIMIT = 16 * 1024 * 1024;

/**
 * The list's URL, or null. The host must be a dotted name (no IP literals).
 * Our own host is refused: it would only nest requests.
 * @param {URL} url
 * @returns {URL | null}
 */
function resolveRemoteUrl(url) {
    if (!/^\/(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*(?::\d+)?\/./i.test(url.pathname)) return null;
    let remote;
    try {
        remote = new URL(`https:/${url.pathname}${url.search}`);
    } catch {
        return null;
    }
    return remote.hostname === url.hostname ? null : remote;
}

/**
 * A list whose first entry has no comma is a bare CIDR list, else classical.
 * @param {Uint8Array} bytes
 * @returns {'classical' | 'bare'}
 */
function detectMode(bytes) {
    // the first entry normally follows a short comment block
    const head = new TextDecoder().decode(bytes.subarray(0, 64 * 1024));
    for (const raw of head.split('\n')) {
        const line = raw.trim();
        if (line === '' || line.startsWith('#') || line.startsWith('//')) continue;
        return line.includes(',') ? 'classical' : 'bare';
    }
    return 'classical';
}

/**
 * Read a body of at most `limit` bytes; null when it is longer. Stops reading
 * at the limit: the upstream may not send a content-length.
 * @param {Response} resp
 * @param {number} limit
 * @returns {Promise<Uint8Array | null>}
 */
async function readLimited(resp, limit) {
    if (!resp.body) return new Uint8Array(0);
    const chunks = [];
    let size = 0;
    for await (const chunk of resp.body) {
        size += chunk.byteLength;
        if (size > limit) return null; // leaving the loop cancels the stream
        chunks.push(chunk);
    }
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, at);
        at += chunk.byteLength;
    }
    return bytes;
}

/** @param {Uint8Array} bytes */
async function sha256Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * If-None-Match with weak comparison (RFC 9110 13.1.2): "*" alone, or a list of
 * entity-tags parsed as quoted strings.
 */
function etagMatches(header, etag) {
    if (!header) return false;
    if (header.trim() === '*') return true;
    const opaque = (t) => t.replace(/^W\//, '');
    const tags = header.match(/(?:W\/)?"[^"]*"/g) || [];
    return tags.some((t) => opaque(t) === opaque(etag));
}

/** Plain-text error response, never cached. */
function errorResponse(status, message, extra = {}) {
    return new Response(`${message}\n`, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...extra },
    });
}

/**
 * Fetch and convert. Only a complete upstream 200 with valid UTF-8 is
 * converted: upstream 404 -> 404, nothing usable / over a limit / invalid
 * UTF-8 -> 422, any other upstream failure -> 502.
 * @param {URL} remote
 * @returns {Promise<Response>}
 */
async function convertRemote(remote) {
    // the query may hold a credential: keep it out of the output and messages
    const source = `${remote.origin}${remote.pathname}`;
    let bytes;
    try {
        const upstream = await fetch(remote.href);
        if (upstream.status === 404) return errorResponse(404, `Not found: ${source}`);
        // includes 206 Partial Content: a partial list must not look complete
        if (upstream.status !== 200) return errorResponse(502, `Upstream returned ${upstream.status} for ${source}`);
        bytes = await readLimited(upstream, UPSTREAM_LIMIT);
    } catch (e) {
        return errorResponse(502, `Cannot fetch ${source}: ${e && e.message}`);
    }
    if (!bytes) return errorResponse(422, `Cannot convert ${source}: larger than ${UPSTREAM_LIMIT} bytes`);

    const converted = convertToScepter(bytes, detectMode(bytes), source);
    if (converted.invalidUtf8) return errorResponse(422, `Cannot convert ${source}: invalid UTF-8`);
    if (converted.error !== undefined) return errorResponse(422, `Cannot convert ${source}: ${converted.error}`);

    const headers = {
        'content-type': 'application/yaml; charset=utf-8',
        'cache-control': CACHE_CONTROL,
        etag: `W/"s1-${await sha256Hex(converted.body)}"`,
    };
    if (converted.skippedHeader) headers['x-scepter-skipped'] = converted.skippedHeader;
    return new Response(converted.body, { status: 200, headers });
}

export default {
    /**
     * Converted lists are kept in the edge cache, keyed by request URL, so a
     * large list is converted once per s-maxage; failures are never cached.
     * @param {Request} request
     */
    async fetch(request, _env, ctx) {
        const remote = resolveRemoteUrl(new URL(request.url));
        if (!remote) return new Response(null, { status: 404 });
        if (request.method !== 'GET' && request.method !== 'HEAD') {
            return errorResponse(405, 'Method Not Allowed', { allow: 'GET, HEAD' });
        }

        const cache = caches.default;
        const cacheKey = new Request(request.url);
        let response = await cache.match(cacheKey);
        if (!response) {
            response = await convertRemote(remote);
            if (response.status === 200) ctx.waitUntil(cache.put(cacheKey, response.clone()));
        }

        const etag = response.headers.get('etag');
        if (etag && etagMatches(request.headers.get('if-none-match'), etag)) {
            return new Response(null, { status: 304, headers: { etag, 'cache-control': CACHE_CONTROL } });
        }
        return request.method === 'HEAD' ? new Response(null, response) : response;
    },
};
