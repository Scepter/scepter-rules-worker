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
 */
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
 * scepter native rule-set file (docs/design/rule-set.md, sections 3 and 10):
 *
 *   rule-set-version: 1
 *   entries:
 *     domain:
 *       - '+.example.com'
 *
 * Lines scepter cannot express (other rule types) and values it would read
 * differently from mihomo are skipped and summarized in a leading comment and
 * the X-Scepter-Skipped header. The kernel validates the result again.
 * --------------------------------------------------------------------------- */

const SCEPTER_CACHE_CONTROL = 'public, max-age=300, s-maxage=3600';
// scepter limits (src/ruleset.rs, src/domain.rs). Entry / regex / wildcard /
// keyword budgets are for the whole config in scepter; one list over them can
// never load, so it is rejected here (422).
const SCEPTER_LIMITS = {
    fileBytes: 8 * 1024 * 1024,
    lineBytes: 4096, // without line ending
    regexBytes: 2048,
    entries: 250000,
    regexes: 64,
    wildcards: 256,
    keywords: 4096,
    keywordBytes: 256 * 1024,
};
// upstream lists larger than this are not converted (the output limit is 8 MiB anyway)
const SCEPTER_UPSTREAM_LIMIT = 16 * 1024 * 1024;
const SCEPTER_FIELDS = ['domain', 'domain-keyword', 'domain-wildcard', 'domain-regex', 'ip-cidr'];
// skipped-type summary: at most this many type names, the rest count as "other"
const SCEPTER_SKIPPED_TYPES = 16;
// fast path: an already-normalized ASCII DOMAIN / DOMAIN-SUFFIX (the bulk of geosite lists)
const SCEPTER_FAST_DOMAIN_RE = /^(DOMAIN|DOMAIN-SUFFIX),([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\r?$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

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

class ConversionError extends Error {
    constructor(message) {
        super(message);
        this.name = 'ConversionError';
    }
}

/** Lines skipped while converting. */
class Skipped {
    constructor() {
        /** @type {Map<string, number>} */
        this.types = new Map();
        this.otherTypes = 0;
        this.bad = 0;
        this.firstBad = '';
    }

    unsupported(type) {
        if (this.types.has(type)) this.types.set(type, this.types.get(type) + 1);
        else if (this.types.size < SCEPTER_SKIPPED_TYPES) this.types.set(type, 1);
        else this.otherTypes++;
    }

    invalid(line, raw, reason) {
        this.bad++;
        if (!this.firstBad) this.firstBad = `line ${line} ${preview(raw)}: ${reason}`;
    }

    get count() {
        let n = this.otherTypes + this.bad;
        for (const v of this.types.values()) n += v;
        return n;
    }

    /** Human summary (may contain non-ASCII from the upstream line), or ''. */
    summary() {
        const parts = [];
        const types = [...this.types].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
        if (types.length) {
            const list = types.map(([t, n]) => `${shortName(t)} x${n}`);
            if (this.otherTypes) list.push(`other x${this.otherTypes}`);
            parts.push(`unsupported types: ${list.join(', ')}`);
        }
        if (this.bad) parts.push(`invalid values: ${this.bad} (first: ${this.firstBad})`);
        return parts.join('; ');
    }

    /** Short ASCII version for the response header. */
    header() {
        const parts = [...this.types].map(([t, n]) => `${asciiOnly(shortName(t)).replace(/ /g, '?')}=${n}`);
        if (this.otherTypes) parts.push(`other=${this.otherTypes}`);
        if (this.bad) parts.push(`invalid=${this.bad}`);
        return parts.join(', ').slice(0, 512);
    }
}

function shortName(type) {
    return type.length > 32 ? `${type.slice(0, 32)}...` : type;
}

/** Printable ASCII only (space kept); anything else becomes "?". */
function asciiOnly(s) {
    return s.replace(/[^\x20-\x7e]/g, '?');
}

/**
 * Split a classical line like mihomo's ParseRulePayload: split on commas, trim
 * spaces of every part, type is case-insensitive. DOMAIN-REGEX keeps all parts
 * after the first comma (a regex may contain commas); other types only read
 * the second part (no-resolve, src, target are ignored).
 * @returns {{ type: string, value: string | null }}
 */
function splitClassical(line) {
    const comma = line.indexOf(',');
    if (comma < 0) return { type: line.trim(), value: null };
    const type = line.slice(0, comma).replace(/^ +| +$/g, '').toUpperCase();
    const parts = line.slice(comma + 1).split(',').map((p) => p.replace(/^ +| +$/g, ''));
    return { type, value: type === 'DOMAIN-REGEX' ? parts.join(',') : parts[0] };
}

function checkText(value) {
    if (!value) throw new Error('empty value');
    // eslint-disable-next-line no-control-regex
    if (/[\s\x00-\x1f\x7f-\x9f\u0085\u2028\u2029]/.test(value)) {
        throw new Error('whitespace or control character');
    }
}

function checkAscii(value) {
    // eslint-disable-next-line no-control-regex
    if (!/^[\x00-\x7f]*$/.test(value)) throw new Error('non-ASCII (use xn-- punycode)');
}

/**
 * DOMAIN / DOMAIN-SUFFIX value. mihomo compares these literally, so forms that
 * scepter would normalize into a wider match are rejected.
 */
function domainName(value) {
    checkText(value);
    checkAscii(value);
    if (/[*?]/.test(value)) throw new Error('"*" or "?" (wildcards are DOMAIN-WILDCARD)');
    if (value.startsWith('+.')) throw new Error('"+." prefix');
    if (value.endsWith('.')) throw new Error('trailing dot');
    if (value.startsWith('.') || value.includes('..')) throw new Error('empty label');
    return value.toLowerCase();
}

function keyword(value) {
    checkText(value);
    checkAscii(value);
    return value.toLowerCase();
}

function wildcard(value) {
    checkText(value);
    checkAscii(value);
    if (value.startsWith('+.')) throw new Error('"+." prefix');
    if (value.endsWith('.')) throw new Error('trailing dot');
    const pattern = value.toLowerCase().replace(/\*+/g, '*');
    if (!/^[a-z0-9\-_.*?]+$/.test(pattern)) throw new Error('only letters, digits and - _ . * ? allowed');
    if (pattern.startsWith('.') || pattern.includes('..')) throw new Error('empty label');
    return pattern;
}

/**
 * Regex: mihomo uses a .NET-style engine (regexp2), scepter uses Rust regex.
 * Reject what surely cannot work in scepter or would mean something else:
 * lookaround, atomic groups, backreferences, \p / \Q, character class
 * subtraction `[a-z-[aeiou]]` (a union in Rust: wider match), unbalanced
 * groups or classes, and (?x) patterns (comments and whitespace are not
 * analyzed here). Escapes are honored, so `\\1` is a literal backslash and 1.
 * scepter compiles the result again; what slips through fails there loudly.
 */
function regex(value) {
    checkText(value);
    if (utf8Length(value) > SCEPTER_LIMITS.regexBytes) throw new Error(`longer than ${SCEPTER_LIMITS.regexBytes} bytes`);
    if (/\(\?[a-zA-Z]*x/.test(value)) throw new Error('(?x) extended mode is not converted');
    let parens = 0;
    let classes = 0;
    let dash = false;
    for (let i = 0; i < value.length; i++) {
        const c = value[i];
        if (c === '\\') {
            const n = value[i + 1];
            if (n === undefined) throw new Error('trailing backslash');
            if (classes === 0 && n >= '1' && n <= '9') throw new Error('backreference is not supported');
            if (n === 'k' && value[i + 2] === '<') throw new Error('backreference is not supported');
            if (n === 'p' || n === 'P' || n === 'Q') throw new Error(`\\${n} is not supported`);
            i++;
            dash = false;
            continue;
        }
        if (classes > 0) {
            if (c === '[') {
                if (dash) throw new Error('character class subtraction "-[" (.NET regex in mihomo, a union in Rust)');
                classes++;
            } else if (c === ']') {
                classes--;
            }
            dash = c === '-';
            continue;
        }
        if (c === '[') {
            classes = 1;
            // a leading ^ and a ] right after [ (or [^) are literal
            if (value[i + 1] === '^') i++;
            if (value[i + 1] === ']') i++;
            dash = false;
        } else if (c === '(') {
            if (value[i + 1] === '?') {
                const n = value[i + 2];
                if (n === '=' || n === '!' || n === '>') throw new Error('lookahead or atomic group is not supported');
                if (n === '<' && (value[i + 3] === '=' || value[i + 3] === '!')) {
                    throw new Error('lookbehind is not supported');
                }
            }
            parens++;
        } else if (c === ')') {
            if (--parens < 0) throw new Error('unbalanced ")"');
        }
    }
    if (parens !== 0) throw new Error('unbalanced "("');
    if (classes !== 0) throw new Error('unclosed "["');
    return value;
}

/** Strict `addr/prefix` (bare address allowed for bare lists: /32 or /128 added). */
function cidr(value, allowBare) {
    checkText(value);
    const slash = value.indexOf('/');
    const addr = slash < 0 ? value : value.slice(0, slash);
    const prefix = slash < 0 ? null : value.slice(slash + 1);
    let max;
    if (IPV4_RE.test(addr)) {
        max = 32;
    } else if (addr.includes(':') && /^[0-9A-Fa-f:.]+$/.test(addr)) {
        try {
            new URL(`http://[${addr}]/`);
        } catch {
            throw new Error('invalid IPv6 address');
        }
        max = 128;
    } else {
        throw new Error('invalid IP address');
    }
    if (prefix === null) {
        if (!allowBare) throw new Error('missing prefix length');
        return `${addr}/${max}`;
    }
    if (!/^(0|[1-9]\d{0,2})$/.test(prefix) || Number(prefix) > max) {
        throw new Error(`prefix length must be 0-${max} without leading zeros`);
    }
    return value;
}

/**
 * Convert one classical line. Returns [field, value] or a skip reason.
 * @returns {[string, string] | { type: string } | { reason: string }}
 */
function convertClassicalLine(line, mode) {
    if (mode === 'bare') {
        if (line.includes(',')) return { reason: 'expected a bare IP or CIDR' };
        return ['ip-cidr', cidr(line, true)];
    }
    const { type, value } = splitClassical(line);
    if (value === null) return { reason: 'missing comma (TYPE,value)' };
    if (!type) return { reason: 'missing type' };
    switch (type) {
        case 'DOMAIN':
            return ['domain', value === '.' ? '.' : domainName(value)];
        case 'DOMAIN-SUFFIX':
            return ['domain', `+.${domainName(value)}`];
        case 'DOMAIN-KEYWORD':
            return ['domain-keyword', keyword(value)];
        case 'DOMAIN-WILDCARD':
            return ['domain-wildcard', wildcard(value)];
        case 'DOMAIN-REGEX':
            return ['domain-regex', regex(value)];
        case 'IP-CIDR':
        case 'IP-CIDR6':
            return ['ip-cidr', cidr(value, false)];
        default:
            return { type };
    }
}

/** YAML single-quoted scalar: `'` doubled, everything else as is. */
function quote(value) {
    return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Convert a whole upstream list. Throws ConversionError for whole-list
 * failures (nothing usable, over a scepter limit).
 * @param {string} text
 * @param {ScepterSourceMode} mode
 * @param {string} source upstream path, for the header comment
 * @returns {{ body: string, skipped: Skipped }}
 */
function convertToScepter(text, mode, source) {
    const lines = text.replace(/^\uFEFF/, '').split('\n');
    // finished output lines per field (`    - '<value>'`), so the bulk path does no further work
    /** @type {Record<string, string[]>} */
    const out = Object.fromEntries(SCEPTER_FIELDS.map((f) => [f, []]));
    // output size so far (UTF-16 units; each line + newline), checked as it grows
    let size = 0;
    const grow = (item) => {
        size += item.length + 1;
        if (size > SCEPTER_LIMITS.fileBytes) {
            throw new ConversionError(`over scepter limit: file bytes > ${SCEPTER_LIMITS.fileBytes}`);
        }
        if (++entries > SCEPTER_LIMITS.entries) {
            throw new ConversionError(`over scepter limit: entries > ${SCEPTER_LIMITS.entries}`);
        }
    };
    const push = (field, value) => {
        const item = `    - ${quote(value)}`;
        if (utf8Length(item) > SCEPTER_LIMITS.lineBytes) {
            throw new ConversionError(`over scepter limit: a line longer than ${SCEPTER_LIMITS.lineBytes} bytes`);
        }
        grow(item);
        out[field].push(item);
    };
    const skipped = new Skipped();
    let entries = 0;
    let keywordBytes = 0;
    for (let i = 0; i < lines.length; i++) {
        if (mode === 'classical') {
            const fast = SCEPTER_FAST_DOMAIN_RE.exec(lines[i]);
            // safe ASCII without quotes; the upstream line itself bounds the length
            if (fast && fast[0].length < SCEPTER_LIMITS.lineBytes - 16) {
                const item = fast[1] === 'DOMAIN' ? `    - '${fast[2]}'` : `    - '+.${fast[2]}'`;
                grow(item);
                out.domain.push(item);
                continue;
            }
        }
        const line = lines[i].trim();
        if (!line || line.startsWith('#') || line.startsWith('//')) continue;
        let result;
        try {
            result = convertClassicalLine(line, mode);
        } catch (e) {
            skipped.invalid(i + 1, line, e.message);
            continue;
        }
        if (!Array.isArray(result)) {
            if (result.type) skipped.unsupported(result.type);
            else skipped.invalid(i + 1, line, result.reason);
            continue;
        }
        const [field, value] = result;
        push(field, value);
        if (field === 'domain-keyword') keywordBytes += utf8Length(value);
    }
    const over = (what, n, limit) => {
        if (n > limit) throw new ConversionError(`over scepter limit: ${what} ${n} > ${limit}`);
    };
    over('regexes', out['domain-regex'].length, SCEPTER_LIMITS.regexes);
    over('wildcards', out['domain-wildcard'].length, SCEPTER_LIMITS.wildcards);
    over('keywords', out['domain-keyword'].length, SCEPTER_LIMITS.keywords);
    over('keyword bytes', keywordBytes, SCEPTER_LIMITS.keywordBytes);
    if (entries === 0) {
        const why = skipped.summary();
        throw new ConversionError(`no usable entries${why ? ` (${why})` : ''}`);
    }

    const parts = [`# converted from ${source}`];
    const summary = skipped.summary();
    if (summary) {
        // one comment line, bounded so it stays under the line limit
        // ASCII only: upstream text could carry characters the YAML reader rejects
        const line = asciiOnly(`# skipped ${skipped.count}: ${summary}`);
        parts.push(line.length > 1000 ? `${line.slice(0, 1000)}...` : line);
    }
    parts.push('rule-set-version: 1', 'entries:');
    for (const field of SCEPTER_FIELDS) {
        if (!out[field].length) continue;
        parts.push(`  ${field}:`, out[field].join('\n'));
    }
    const body = `${parts.join('\n')}\n`;
    // a UTF-16 code unit is at most 3 UTF-8 bytes: only count exactly when it could be over
    if (body.length * 3 > SCEPTER_LIMITS.fileBytes) {
        over('file bytes', utf8Length(body), SCEPTER_LIMITS.fileBytes);
    }
    return { body, skipped };
}

function utf8Length(s) {
    // ASCII fast path; fall back to the encoder for non-ASCII
    // eslint-disable-next-line no-control-regex
    return /^[\x00-\x7f]*$/.test(s) ? s.length : new TextEncoder().encode(s).length;
}

function preview(s) {
    return s.length > 64 ? `${s.slice(0, 64)}... (${s.length} chars)` : s;
}

async function sha256Hex(text) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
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
        let text;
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
            const bytes = await githubResp.arrayBuffer();
            if (bytes.byteLength > SCEPTER_UPSTREAM_LIMIT) {
                return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: upstream larger than ${SCEPTER_UPSTREAM_LIMIT} bytes`);
            }
            try {
                text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
            } catch {
                return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: invalid UTF-8`);
            }
        } catch (e) {
            return scepterError(request, 502, `Cannot fetch ${plan.upstreamPath}: ${e && e.message}`);
        }
        let converted;
        try {
            converted = convertToScepter(text, plan.mode, plan.upstreamPath);
        } catch (e) {
            if (!(e instanceof ConversionError)) throw e;
            return scepterError(request, 422, `Cannot convert ${plan.upstreamPath}: ${e.message}`);
        }
        const headers = {
            'content-type': 'application/yaml; charset=utf-8',
            'cache-control': SCEPTER_CACHE_CONTROL,
            etag: `W/"s1-${await sha256Hex(converted.body)}"`,
        };
        const skipped = converted.skipped.header();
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
    const rawUrl = buildGithubRawUrl(upstreamPath, env);
    const token = resolveToken(env);
    const headers = new Headers();
    if (token) headers.set('Authorization', `token ${token}`);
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
