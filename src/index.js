/* =============================================================================
 * File: index.js
 * Description: Cloudflare Worker fetching from a fixed GitHub repo with
 *              optional token auth and on-the-fly path-based transformations.
 *              Root '/' returns 404; repository settings are hardcoded.
 * Author: Worker-GitHubRaw Maintainers
 * Date: 2025-08-31
 * ============================================================================= */

/**
 * @typedef {Object} Env
 * @property {string} [GH_TOKEN]  GitHub token used as "Authorization: token <value>"
 * @property {string} [UPSTREAM_ORIGIN]  tests/benchmarks only: fetch upstream paths from this origin
 */
import { convertToScepter } from './conv.js';

const GITHUB_RAW_ORIGIN = 'https://raw.githubusercontent.com';
const PUBLIC_PATH_PREFIX = '/rules';
const FIXED_GITHUB = {
    NAME: 'MetaCubeX',
    REPO: 'meta-rules-dat',
    BRANCH: 'meta',
};

/**
 * Build a GitHub Raw URL from the incoming pathname and environment.
 * - If pathname already contains the GitHub Raw origin, normalize and return it.
 * - Otherwise construct: origin / GH_NAME / GH_REPO / (optional GH_BRANCH) / sanitized pathname
 * @param {string} pathname
 * @param {Env} env
 * @returns {string}
 */
function buildGithubRawUrl(pathname, env) {
    if (new RegExp(GITHUB_RAW_ORIGIN, 'i').test(pathname)) {
        return `${GITHUB_RAW_ORIGIN}${pathname.split(GITHUB_RAW_ORIGIN)[1] ?? ''}`;
    }

    const segments = [
        GITHUB_RAW_ORIGIN,
        FIXED_GITHUB.NAME,
        FIXED_GITHUB.REPO,
    ];

    if (FIXED_GITHUB.BRANCH) {
        segments.push(FIXED_GITHUB.BRANCH);
    }

    segments.push(pathname.replace(/^\/+/, ''));
    return segments.join('/');
}

/**
 * Resolve the GitHub token from environment.
 * @param {Env} env
 * @returns {string}
 */
function resolveToken(env) {
    return env.GH_TOKEN ?? '';
}

/**
 * Strip the public routing prefix and return the upstream resource path.
 * Requests must use /rules/<resource> and empty resources are rejected.
 * @param {string} pathname
 * @returns {string | null}
 */
function resolveUpstreamPathname(pathname) {
    if (!pathname.startsWith(PUBLIC_PATH_PREFIX)) {
        return null;
    }

    const resourcePath = pathname.slice(PUBLIC_PATH_PREFIX.length).replace(/^\/+/, '');
    if (!resourcePath) {
        return null;
    }

    return `/${resourcePath}`;
}

/**
 * Determine upstream path and transformation for a given request pathname.
 * - geosite ios -> source from classical and DOMAIN-REGEX -> URL-REGEX
 * - geoip classical -> convert IPv6 IP-CIDR to IP-CIDR6
 * - asn classical -> source from /asn and prefix bare IPv4/IPv6 to IP-CIDR/IP-CIDR6
 * - scepter -> <dir>/scepter/<name>.yaml converted from the classical list (docs/design/rule-set.md section 10)
 * @param {string} pathname
 * @returns {{ upstreamPath: string, transform: ((s: string) => string) | null, scepter?: boolean, mode?: ScepterSourceMode }}
 */
function resolveTransformPlan(pathname) {
    // scepter rule-set: <dir>/scepter/<name>.yaml converted from <classical dir>/<name>.list
    const scepterSource = resolveScepterSource(pathname);
    if (scepterSource) {
        return { upstreamPath: scepterSource.path, transform: null, scepter: true, mode: scepterSource.mode };
    }

    const isList = pathname.endsWith('.list');

    // geosite ios mapping
    if (isList && (pathname.startsWith('/geo-lite/geosite/ios/') || pathname.startsWith('/geo/geosite/ios/'))) {
        const upstreamPath = pathname.replace('/geosite/ios/', '/geosite/classical/');
        return { upstreamPath, transform: transformGeositeDomainRegexToUrlRegex };
    }

    // geoip classical IPv6 conversion
    if (isList && (
        pathname.startsWith('/geo-lite/geoip/classical/') ||
        pathname.startsWith('/geo/geoip/classical/')
    )) {
        return { upstreamPath: pathname, transform: transformGeoipIpv6Cidrs };
    }

    // asn classical mapping from /asn
    if (isList && pathname.startsWith('/asn/classical/')) {
        const upstreamPath = pathname.replace('/asn/classical/', '/asn/');
        return { upstreamPath, transform: transformAsnBareCidrs };
    }

    // default: no transform
    return { upstreamPath: pathname, transform: null };
}

/**
 * Replace leading DOMAIN-REGEX with URL-REGEX on non-comment lines.
 * @param {string} text
 * @returns {string}
 */
function transformGeositeDomainRegexToUrlRegex(text) {
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/^\s*#/.test(line)) {
            continue;
        }
        lines[i] = line.replace(/^\s*DOMAIN-REGEX,/, 'URL-REGEX,');
    }
    return lines.join('\n');
}

/**
 * Convert IPv6 IP-CIDR entries to IP-CIDR6 on non-comment lines.
 * Rule: ^(\s*)IP-CIDR,([^,]*:) -> $1IP-CIDR6,$2
 * @param {string} text
 * @returns {string}
 */
function transformGeoipIpv6Cidrs(text) {
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/^\s*#/.test(line)) {
            continue;
        }
        lines[i] = line.replace(/^(\s*)IP-CIDR,([^,]*:)/, function (_m, pfx, addr) {
            return `${pfx}IP-CIDR6,${addr}`;
        });
    }
    return lines.join('\n');
}

/**
 * Prefix bare IPv4/IPv6 CIDRs with IP-CIDR/IP-CIDR6 on non-comment lines.
 * Only converts lines that contain exactly the address (optionally with prefix).
 * @param {string} text
 * @returns {string}
 */
function transformAsnBareCidrs(text) {
    const lines = text.split('\n');
    const ipv6Re = /^[0-9A-Fa-f:]+(?:\/[0-9]{1,3})?$/;
    const ipv4Re = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/[0-9]{1,2})?$/;
    for (let i = 0; i < lines.length; i++) {
        const original = lines[i];
        if (/^\s*#/.test(original)) {
            continue;
        }
        const trimmed = original.trim();
        if (trimmed.length === 0) {
            continue;
        }
        if (ipv6Re.test(trimmed)) {
            lines[i] = `IP-CIDR6,${trimmed}`;
            continue;
        }
        if (ipv4Re.test(trimmed)) {
            lines[i] = `IP-CIDR,${trimmed}`;
            continue;
        }
    }
    return lines.join('\n');
}

/* -----------------------------------------------------------------------------
 * Scepter rule-set conversion: mihomo classical (or a bare CIDR list) -> the
 * scepter native rule-set file (docs/design/rule-set.md, sections 3 and 10).
 * The conversion itself is Rust compiled to wasm (conv/, see ./conv.js); it is
 * a byte-exact port of the former JS converter: same body, same skipped
 * summary and X-Scepter-Skipped header, same 422 messages.
 * --------------------------------------------------------------------------- */

const SCEPTER_CACHE_CONTROL = 'public, max-age=300, s-maxage=3600';
// upstream lists larger than this are not converted (the output limit is 8 MiB anyway)
const SCEPTER_UPSTREAM_LIMIT = 16 * 1024 * 1024;

/** @typedef {'classical' | 'bare'} ScepterSourceMode */

/** @type {Array<[string, string, ScepterSourceMode]>} */
const SCEPTER_SOURCES = [
    ['/geo/geosite/scepter/', '/geo/geosite/classical/', 'classical'],
    ['/geo-lite/geosite/scepter/', '/geo-lite/geosite/classical/', 'classical'],
    ['/geo/geoip/scepter/', '/geo/geoip/classical/', 'classical'],
    ['/geo-lite/geoip/scepter/', '/geo-lite/geoip/classical/', 'classical'],
    ['/asn/scepter/', '/asn/', 'bare'],
];

/**
 * `<dir>/scepter/<name>.yaml` -> upstream `<classical dir>/<name>.list`, or null.
 * @param {string} pathname
 * @returns {{ path: string, mode: ScepterSourceMode } | null}
 */
function resolveScepterSource(pathname) {
    for (const [prefix, upstream, mode] of SCEPTER_SOURCES) {
        if (!pathname.startsWith(prefix)) continue;
        const name = pathname.slice(prefix.length);
        if (!name.endsWith('.yaml') || name.includes('/') || name === '.yaml') return null;
        return { path: `${upstream}${name.slice(0, -'.yaml'.length)}.list`, mode };
    }
    return null;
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

/** Plain-text error response, no body for HEAD, never cached. */
function scepterError(request, status, message, extra = {}) {
    const body = request.method === 'HEAD' || message === null ? null : `${message}\n`;
    return new Response(body, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...extra },
    });
}

/**
 * Serve a converted rule-set. The converted body is cached in the edge cache
 * (keyed by request URL) so large lists are converted once per s-maxage.
 * Only GET / HEAD; If-None-Match -> 304. Only a complete upstream 200 with
 * valid UTF-8 is converted; failures are never cached: upstream 404 -> 404,
 * nothing usable / over a limit / invalid UTF-8 -> 422, fetch failure -> 502.
 * @param {{ upstreamPath: string, mode: ScepterSourceMode }} plan
 */
async function handleScepterRequest(plan, request, env, ctx) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
        return scepterError(request, 405, 'Method Not Allowed', { allow: 'GET, HEAD' });
    }
    const cache = typeof caches !== 'undefined' ? caches.default : null;
    const cacheKey = new Request(new URL(request.url).toString(), { method: 'GET' });

    let cached = cache ? await cache.match(cacheKey) : undefined;
    if (!cached) {
        let bytes;
        try {
            const githubResp = await fetchUpstream(plan.upstreamPath, env);
            if (githubResp.status === 404) return scepterError(request, 404, null);
            if (githubResp.status !== 200) {
                // includes 206 Partial Content: a partial list must not look complete
                return scepterError(request, 502, `Upstream returned ${githubResp.status} for ${plan.upstreamPath}`);
            }
            const length = Number(githubResp.headers.get('content-length'));
            if (length > SCEPTER_UPSTREAM_LIMIT) {
                return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: upstream larger than ${SCEPTER_UPSTREAM_LIMIT} bytes`);
            }
            bytes = await githubResp.arrayBuffer();
            if (bytes.byteLength > SCEPTER_UPSTREAM_LIMIT) {
                return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: upstream larger than ${SCEPTER_UPSTREAM_LIMIT} bytes`);
            }
        } catch (e) {
            return scepterError(request, 502, `Cannot fetch ${plan.upstreamPath}: ${e && e.message}`);
        }
        const converted = convertToScepter(new Uint8Array(bytes), plan.mode, plan.upstreamPath);
        if (converted.invalidUtf8) {
            return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: invalid UTF-8`);
        }
        if (converted.error !== undefined) {
            return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: ${converted.error}`);
        }
        const headers = {
            'content-type': 'application/yaml; charset=utf-8',
            'cache-control': SCEPTER_CACHE_CONTROL,
            etag: `W/"s1-${await sha256Hex(converted.body)}"`,
        };
        const skipped = converted.skippedHeader;
        if (skipped) headers['x-scepter-skipped'] = skipped;
        cached = new Response(converted.body, { status: 200, headers });
        if (cache) {
            const put = cache.put(cacheKey, cached.clone());
            if (ctx && ctx.waitUntil) ctx.waitUntil(put);
            else await put;
        }
    }

    const etag = cached.headers.get('etag');
    if (etag && etagMatches(request.headers.get('if-none-match'), etag)) {
        return new Response(null, { status: 304, headers: { etag, 'cache-control': SCEPTER_CACHE_CONTROL } });
    }
    if (request.method === 'HEAD') {
        return new Response(null, { status: 200, headers: cached.headers });
    }
    return cached;
}

/**
 * Fetch an upstream path from GitHub Raw, with the token if configured.
 * @param {string} upstreamPath
 * @param {Env} env
 * @returns {Promise<Response>}
 */
function fetchUpstream(upstreamPath, env) {
    // UPSTREAM_ORIGIN is for local tests and benchmarks only; no token is sent there
    if (env.UPSTREAM_ORIGIN) return fetch(`${env.UPSTREAM_ORIGIN}${upstreamPath}`);
    const rawUrl = buildGithubRawUrl(upstreamPath, env);
    const token = resolveToken(env);
    const headers = new Headers();
    // buildGithubRawUrl splices request paths into the URL, so a path like
    // /https://raw.githubusercontent.com.evil.example/x yields another host:
    // only ever send the token to GitHub raw itself
    if (token && new URL(rawUrl).origin === GITHUB_RAW_ORIGIN) headers.set('Authorization', `token ${token}`);
    return fetch(rawUrl, { headers });
}

function upstreamError(status) {
    if (status === 404) {
        return new Response(null, { status: 404 });
    }
    const errMsg = 'Unable to retrieve the file. Please verify the path or TOKEN.';
    return new Response(errMsg, { status, headers: { 'cache-control': 'no-store' } });
}


/**
 * Fetch file content from GitHub Raw.
 * Forwards Authorization header when GH_TOKEN is present.
 * Streams upstream body and headers on success.
 * Returns 404 on upstream 404; otherwise returns a fixed error text.
 * @param {string} urlPathname
 * @param {Request} request
 * @param {Env} env
 * @returns {Promise<Response>}
 */
async function handleGithubFileRequest(
    urlPathname,
    request,
    env,
    ctx
) {
    const plan = resolveTransformPlan(urlPathname);
    if (plan.scepter) {
        return handleScepterRequest(plan, request, env, ctx);
    }

    const githubResp = await fetchUpstream(plan.upstreamPath, env);

    if (githubResp.ok) {
        if (plan.transform) {
            const text = await githubResp.text();
            const transformed = plan.transform(text);
            const contentType = githubResp.headers.get('content-type') || 'text/plain; charset=utf-8';
            return new Response(transformed, {
                status: 200,
                headers: { 'content-type': contentType },
            });
        }
        return new Response(githubResp.body, {
            status: githubResp.status,
            headers: githubResp.headers,
        });
    }

    return upstreamError(githubResp.status);
}

export default {
    /**
     * Cloudflare Worker entrypoint.
    * Routes: '/rules/<resource>' -> handleGithubFileRequest, others -> 404
     * @param {Request} request
     * @param {Env} env
     * @param {*} ctx
     * @returns {Promise<Response>}
     */
    async fetch(
        request,
        env,
        ctx
    ) {
        const url = new URL(request.url);
        const upstreamPathname = resolveUpstreamPathname(url.pathname);
        if (!upstreamPathname) {
            return new Response(null, { status: 404 });
        }
        return handleGithubFileRequest(upstreamPathname, request, env, ctx);
    },
};
