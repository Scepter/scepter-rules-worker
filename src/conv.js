/**
 * Loader for the Rust converter (conv/, built to src/scepter_conv.wasm by
 * `npm run build:wasm`). Raw ABI, no wasm-bindgen:
 *   input_alloc(len) -> ptr    buffer for `source ++ list`
 *   run(mode, sourceLen) -> 0 ok | 1 conversion error | 2 invalid UTF-8 | 3 bad source
 *   result_ptr/len, header_ptr/len, release()
 * Workers run one request at a time per isolate and the call is synchronous,
 * so the module-level instance is never used re-entrantly.
 */
import wasmModule from './scepter_conv.wasm';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** @type {WebAssembly.Exports | null} */
let exports = null;

function instance() {
    // created lazily, and again after a trap left the old one unusable
    if (!exports) exports = new WebAssembly.Instance(wasmModule, {}).exports;
    return exports;
}

/**
 * @param {Uint8Array} bytes upstream list as fetched
 * @param {'classical' | 'bare'} mode
 * @param {string} source upstream path, for the header comment
 * @returns {{ body: Uint8Array, skippedHeader: string } | { error: string } | { invalidUtf8: true }}
 */
export function convertToScepter(bytes, mode, source) {
    const w = instance();
    try {
        const src = encoder.encode(source);
        const ptr = w.input_alloc(src.length + bytes.length);
        // views are taken after every call that may grow memory
        const mem = new Uint8Array(w.memory.buffer);
        mem.set(src, ptr);
        mem.set(bytes, ptr + src.length);
        const status = w.run(mode === 'bare' ? 1 : 0, src.length);
        const view = (p, n) => new Uint8Array(w.memory.buffer, p, n);
        let result;
        if (status === 0) {
            result = {
                body: view(w.result_ptr(), w.result_len()).slice(),
                skippedHeader: decoder.decode(view(w.header_ptr(), w.header_len())),
            };
        } else if (status === 1) {
            result = { error: decoder.decode(view(w.result_ptr(), w.result_len())) };
        } else if (status === 2) {
            result = { invalidUtf8: true };
        } else {
            throw new Error(`scepter converter: unexpected status ${status}`);
        }
        w.release();
        return result;
    } catch (e) {
        // a trap (e.g. out of memory) leaves the instance in an unknown state:
        // drop it, the next call starts a fresh one
        exports = null;
        throw e;
    }
}

// Warm up at startup (global scope; not part of a request's CPU time).
// V8 compiles wasm lazily with the baseline compiler (Liftoff) and tiers hot
// functions up to TurboFan in the background only after they used up a
// budget; the optimized code is picked up on the next call (no OSR). Without
// this, the first one or two large conversions in a fresh isolate run at
// baseline speed (about 2x slower). A ~65 KiB list converted a few times is
// enough to trigger the tier-up; the compile finishes while the first request
// waits for its upstream fetch.
{
    const lines = [];
    for (let i = 0; i < 2000; i++) {
        lines.push(i % 3 ? `DOMAIN-SUFFIX,w${i}.example-${i % 97}.com` : `DOMAIN,host${i}.cdn.example.net\r`);
    }
    lines.push('DOMAIN-KEYWORD,k', 'DOMAIN-WILDCARD,*.w.com', 'IP-CIDR,1.0.0.0/8', 'IP-CIDR6,2001:db8::/32', 'X,y', 'DOMAIN,c..d', '');
    const warm = encoder.encode(lines.join('\n'));
    for (let i = 0; i < 4; i++) convertToScepter(warm, 'classical', '/warmup');
    convertToScepter(encoder.encode('1.0.0.0/8\n::1\n'), 'bare', '/warmup');
}
