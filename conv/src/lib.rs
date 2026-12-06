//! mihomo classical rule list (or bare CIDR list) -> Scepter native rule-set
//! YAML. A byte-exact port of `convertToScepter` in `.tmp/_worker.js`: same
//! output, same skipped summary, same error messages, same limits.
//!
//! JS string semantics that matter here and are reproduced deliberately:
//! - `String.prototype.trim` / regex `\s` use the ECMAScript whitespace set,
//!   not Rust's `char::is_whitespace` (JS includes U+FEFF, excludes U+0085).
//! - `.length` / `.slice` count UTF-16 code units (size accounting, previews,
//!   the 32-unit type names); a cut inside a surrogate pair leaves a lone
//!   surrogate, which becomes U+FFFD when encoded and "?" in `asciiOnly`.
//! - `TextDecoder` already drops one leading BOM, then the converter drops
//!   another one.

#![forbid(unsafe_op_in_unsafe_fn)]

use std::fmt::Write as _;
use std::net::Ipv6Addr;

pub const FILE_BYTES: usize = 8 * 1024 * 1024;
pub const LINE_BYTES: usize = 4096;
pub const REGEX_BYTES: usize = 2048;
pub const ENTRIES: usize = 250_000;
pub const REGEXES: usize = 64;
pub const WILDCARDS: usize = 256;
pub const KEYWORDS: usize = 4096;
pub const KEYWORD_BYTES: usize = 256 * 1024;
const SKIPPED_TYPES: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Classical,
    Bare,
}

#[derive(Debug)]
pub enum Error {
    /// The input is not valid UTF-8 (`TextDecoder` with `fatal: true`).
    InvalidUtf8,
    /// `ConversionError`: whole-list failure, message as in the JS version.
    Conversion(String),
}

pub struct Output {
    /// The converted file is `body[start..]`.
    pub body: Vec<u8>,
    pub start: usize,
    /// `X-Scepter-Skipped` value ('' when nothing was skipped).
    pub skipped_header: String,
}

// field indexes, in output order (SCEPTER_FIELDS)
const DOMAIN: usize = 0;
const KEYWORD: usize = 1;
const WILDCARD: usize = 2;
const REGEX: usize = 3;
const CIDR: usize = 4;
const FIELD_NAMES: [&str; 5] = ["domain", "domain-keyword", "domain-wildcard", "domain-regex", "ip-cidr"];

/// ECMAScript WhiteSpace + LineTerminator (what `trim` and `\s` use).
#[inline]
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

fn js_trim(s: &str) -> &str {
    // ASCII fast path for the common case
    let b = s.as_bytes();
    let (mut start, mut end) = (0, b.len());
    while start < end && matches!(b[start], b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C) {
        start += 1;
    }
    while end > start && matches!(b[end - 1], b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C) {
        end -= 1;
    }
    let s = &s[start..end];
    if s.is_empty() || (s.as_bytes()[0] < 0x80 && s.as_bytes()[s.len() - 1] < 0x80) {
        return s;
    }
    s.trim_matches(js_space)
}

/// `.replace(/^ +| +$/g, '')`: spaces only.
fn trim_spaces(s: &str) -> &str {
    s.trim_matches(' ')
}

#[inline]
fn utf16_len(s: &str) -> usize {
    // every char is 1 unit except 4-byte UTF-8 sequences (2 units)
    let b = s.as_bytes();
    let mut n = 0;
    for &x in b {
        if x & 0xC0 != 0x80 {
            n += 1;
            if x >= 0xF0 {
                n += 1;
            }
        }
    }
    n
}

/// First `n` UTF-16 units of `s`; a surrogate pair cut in half becomes U+FFFD.
fn utf16_prefix(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut units = 0;
    for c in s.chars() {
        let w = c.len_utf16();
        if units + w > n {
            if units < n {
                out.push('\u{FFFD}');
            }
            break;
        }
        out.push(c);
        units += w;
    }
    out
}

fn short_name(t: &str) -> String {
    if utf16_len(t) > 32 {
        let mut s = utf16_prefix(t, 32);
        s.push_str("...");
        s
    } else {
        t.to_string()
    }
}

fn preview(s: &str) -> String {
    let n = utf16_len(s);
    if n > 64 {
        format!("{}... ({} chars)", utf16_prefix(s, 64), n)
    } else {
        s.to_string()
    }
}

/// Printable ASCII kept, every other UTF-16 unit becomes "?".
fn ascii_only(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            for _ in 0..c.len_utf16() {
                out.push('?');
            }
        }
    }
    out
}

/// JS `a < b` on strings: UTF-16 code unit order.
fn js_less(a: &str, b: &str) -> bool {
    a.encode_utf16().lt(b.encode_utf16())
}

fn js_upper(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_uppercase()
    } else {
        s.to_uppercase()
    }
}

struct Skipped {
    /// insertion order, like a JS Map
    types: Vec<(String, usize)>,
    other_types: usize,
    bad: usize,
    first_bad: Option<String>,
}

impl Skipped {
    fn new() -> Self {
        Skipped { types: Vec::new(), other_types: 0, bad: 0, first_bad: None }
    }

    fn unsupported(&mut self, t: &str) {
        if let Some(e) = self.types.iter_mut().find(|(k, _)| k == t) {
            e.1 += 1;
        } else if self.types.len() < SKIPPED_TYPES {
            self.types.push((t.to_string(), 1));
        } else {
            self.other_types += 1;
        }
    }

    fn invalid(&mut self, line: usize, raw: &str, reason: &str) {
        self.bad += 1;
        if self.first_bad.is_none() {
            self.first_bad = Some(format!("line {} {}: {}", line, preview(raw), reason));
        }
    }

    fn count(&self) -> usize {
        self.other_types + self.bad + self.types.iter().map(|t| t.1).sum::<usize>()
    }

    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut types: Vec<&(String, usize)> = self.types.iter().collect();
        types.sort_by(|a, b| {
            b.1.cmp(&a.1).then_with(|| {
                if js_less(&a.0, &b.0) {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                }
            })
        });
        if !types.is_empty() {
            let mut list: Vec<String> = types.iter().map(|(t, n)| format!("{} x{}", short_name(t), n)).collect();
            if self.other_types > 0 {
                list.push(format!("other x{}", self.other_types));
            }
            parts.push(format!("unsupported types: {}", list.join(", ")));
        }
        if self.bad > 0 {
            parts.push(format!(
                "invalid values: {} (first: {})",
                self.bad,
                self.first_bad.as_deref().unwrap_or("")
            ));
        }
        parts.join("; ")
    }

    fn header(&self) -> String {
        let mut parts: Vec<String> = self
            .types
            .iter()
            .map(|(t, n)| format!("{}={}", ascii_only(&short_name(t)).replace(' ', "?"), n))
            .collect();
        if self.other_types > 0 {
            parts.push(format!("other={}", self.other_types));
        }
        if self.bad > 0 {
            parts.push(format!("invalid={}", self.bad));
        }
        let mut s = parts.join(", ");
        s.truncate(512); // all ASCII
        s
    }
}

type V<T> = Result<T, &'static str>;
type VS<T> = Result<T, String>;

/// `checkText`: not empty, no `\s` / C0 / DEL / C1 / U+0085 / U+2028 / U+2029.
fn check_text(v: &str) -> V<()> {
    if v.is_empty() {
        return Err("empty value");
    }
    for c in v.chars() {
        if js_space(c) || c <= '\u{1F}' || ('\u{7F}'..='\u{9F}').contains(&c) {
            return Err("whitespace or control character");
        }
    }
    Ok(())
}

fn check_ascii(v: &str) -> V<()> {
    if v.is_ascii() {
        Ok(())
    } else {
        Err("non-ASCII (use xn-- punycode)")
    }
}

fn domain_name(v: &str) -> V<String> {
    check_text(v)?;
    check_ascii(v)?;
    if v.bytes().any(|b| b == b'*' || b == b'?') {
        return Err("\"*\" or \"?\" (wildcards are DOMAIN-WILDCARD)");
    }
    if v.starts_with("+.") {
        return Err("\"+.\" prefix");
    }
    if v.ends_with('.') {
        return Err("trailing dot");
    }
    if v.starts_with('.') || v.contains("..") {
        return Err("empty label");
    }
    Ok(v.to_ascii_lowercase())
}

fn keyword(v: &str) -> V<String> {
    check_text(v)?;
    check_ascii(v)?;
    Ok(v.to_ascii_lowercase())
}

fn wildcard(v: &str) -> V<String> {
    check_text(v)?;
    check_ascii(v)?;
    if v.starts_with("+.") {
        return Err("\"+.\" prefix");
    }
    if v.ends_with('.') {
        return Err("trailing dot");
    }
    let mut p = String::with_capacity(v.len());
    for b in v.bytes() {
        if b == b'*' && p.ends_with('*') {
            continue;
        }
        p.push(b.to_ascii_lowercase() as char);
    }
    if !p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?')) {
        return Err("only letters, digits and - _ . * ? allowed");
    }
    if p.starts_with('.') || p.contains("..") {
        return Err("empty label");
    }
    Ok(p)
}

/// See `regex()` in the JS version. Walking bytes is equivalent to walking
/// UTF-16 units here: only ASCII is inspected and any other unit or byte
/// just clears `dash`.
fn regex(v: &str) -> VS<String> {
    check_text(v)?;
    if v.len() > REGEX_BYTES {
        return Err(format!("longer than {} bytes", REGEX_BYTES));
    }
    let b = v.as_bytes();
    // /\(\?[a-zA-Z]*x/
    for i in 0..b.len() {
        if b[i] == b'(' && b.get(i + 1) == Some(&b'?') {
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_alphabetic() {
                if b[j] == b'x' {
                    return Err("(?x) extended mode is not converted".into());
                }
                j += 1;
            }
        }
    }
    let at = |i: usize| b.get(i).copied();
    let mut parens: i64 = 0;
    let mut classes: i64 = 0;
    let mut dash = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            let n = match at(i + 1) {
                None => return Err("trailing backslash".into()),
                Some(n) => n,
            };
            if classes == 0 && (b'1'..=b'9').contains(&n) {
                return Err("backreference is not supported".into());
            }
            if n == b'k' && at(i + 2) == Some(b'<') {
                return Err("backreference is not supported".into());
            }
            if n == b'p' || n == b'P' || n == b'Q' {
                return Err(format!("\\{} is not supported", n as char));
            }
            i += 2;
            dash = false;
            continue;
        }
        if classes > 0 {
            if c == b'[' {
                if dash {
                    return Err("character class subtraction \"-[\" (.NET regex in mihomo, a union in Rust)".into());
                }
                classes += 1;
            } else if c == b']' {
                classes -= 1;
            }
            dash = c == b'-';
            i += 1;
            continue;
        }
        if c == b'[' {
            classes = 1;
            if at(i + 1) == Some(b'^') {
                i += 1;
            }
            if at(i + 1) == Some(b']') {
                i += 1;
            }
            dash = false;
        } else if c == b'(' {
            if at(i + 1) == Some(b'?') {
                let n = at(i + 2);
                if n == Some(b'=') || n == Some(b'!') || n == Some(b'>') {
                    return Err("lookahead or atomic group is not supported".into());
                }
                if n == Some(b'<') && (at(i + 3) == Some(b'=') || at(i + 3) == Some(b'!')) {
                    return Err("lookbehind is not supported".into());
                }
            }
            parens += 1;
        } else if c == b')' {
            parens -= 1;
            if parens < 0 {
                return Err("unbalanced \")\"".into());
            }
        }
        i += 1;
    }
    if parens != 0 {
        return Err("unbalanced \"(\"".into());
    }
    if classes != 0 {
        return Err("unclosed \"[\"".into());
    }
    Ok(v.to_string())
}

/// IPV4_RE: four decimal octets 0-255 without leading zeros.
fn is_ipv4(s: &str) -> bool {
    let mut parts = 0;
    for p in s.split('.') {
        parts += 1;
        let b = p.as_bytes();
        if b.is_empty() || b.len() > 3 || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
            return false;
        }
        let n: u32 = p.parse().unwrap();
        if n > 255 {
            return false;
        }
    }
    parts == 4
}

/// Validates like `new URL('http://[addr]/')` for the `[0-9A-Fa-f:.]` charset.
fn is_ipv6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}

fn cidr(v: &str, allow_bare: bool) -> VS<String> {
    check_text(v)?;
    let (addr, prefix) = match v.find('/') {
        None => (v, None),
        Some(i) => (&v[..i], Some(&v[i + 1..])),
    };
    let max: u32 = if is_ipv4(addr) {
        32
    } else if addr.contains(':') && addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
        if !is_ipv6(addr) {
            return Err("invalid IPv6 address".into());
        }
        128
    } else {
        return Err("invalid IP address".into());
    };
    let prefix = match prefix {
        None => {
            if !allow_bare {
                return Err("missing prefix length".into());
            }
            return Ok(format!("{}/{}", addr, max));
        }
        Some(p) => p,
    };
    let pb = prefix.as_bytes();
    let ok = !pb.is_empty()
        && pb.len() <= 3
        && pb.iter().all(u8::is_ascii_digit)
        && (pb.len() == 1 || pb[0] != b'0')
        && prefix.parse::<u32>().unwrap() <= max;
    if !ok {
        return Err(format!("prefix length must be 0-{} without leading zeros", max));
    }
    Ok(v.to_string())
}

enum Line {
    Entry(usize, String),
    Unsupported(String),
    Reason(&'static str),
}

fn convert_line(line: &str, mode: Mode) -> VS<Line> {
    if mode == Mode::Bare {
        if line.contains(',') {
            return Ok(Line::Reason("expected a bare IP or CIDR"));
        }
        return Ok(Line::Entry(CIDR, cidr(line, true)?));
    }
    // splitClassical
    let comma = match line.find(',') {
        None => return Ok(Line::Reason("missing comma (TYPE,value)")),
        Some(c) => c,
    };
    let ty = js_upper(trim_spaces(&line[..comma]));
    if ty.is_empty() {
        return Ok(Line::Reason("missing type"));
    }
    let rest = &line[comma + 1..];
    let first = || trim_spaces(rest.split(',').next().unwrap_or(""));
    Ok(match ty.as_str() {
        "DOMAIN" => {
            let v = first();
            Line::Entry(DOMAIN, if v == "." { ".".to_string() } else { domain_name(v)? })
        }
        "DOMAIN-SUFFIX" => Line::Entry(DOMAIN, format!("+.{}", domain_name(first())?)),
        "DOMAIN-KEYWORD" => Line::Entry(KEYWORD, keyword(first())?),
        "DOMAIN-WILDCARD" => Line::Entry(WILDCARD, wildcard(first())?),
        "DOMAIN-REGEX" => {
            // parts.join(','), built in one pass (no per-part allocation: a
            // comma-dense line must not blow up memory)
            let mut joined = String::with_capacity(rest.len());
            for (i, part) in rest.split(',').enumerate() {
                if i > 0 {
                    joined.push(',');
                }
                joined.push_str(trim_spaces(part));
            }
            Line::Entry(REGEX, regex(&joined)?)
        }
        "IP-CIDR" | "IP-CIDR6" => Line::Entry(CIDR, cidr(first(), false)?),
        _ => Line::Unsupported(ty),
    })
}

// ---------------------------------------------------------------------------
// Scanning. The fast path is SCEPTER_FAST_DOMAIN_RE
//   ^(DOMAIN|DOMAIN-SUFFIX),([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\r?$
// fused with the output copy: the value is classified and copied in one pass
// (16 bytes at a time with wasm SIMD), straight into the output buffer.
// ---------------------------------------------------------------------------

/// Bytes of spare output capacity kept for one fast-path line (the line is
/// shorter than LINE_BYTES - 16) plus a whole SIMD store past its end.
const FAST_SLACK: usize = LINE_BYTES + 64;

/// Result of scanning a value from `start`: index of the first byte that is
/// not `[a-z0-9_.-]`, or None when the dots make an empty label or the scan
/// went past `limit`. Copies the scanned bytes to `dst` (may write up to 16
/// bytes past the returned length; the caller keeps the slack).
#[inline(always)]
unsafe fn scan_value(b: &[u8], start: usize, limit: usize, dst: *mut u8) -> Option<usize> {
    let mut i = start;
    let mut prev_dot = 1u32; // a leading dot is an empty label
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        use core::arch::wasm32::*;
        while i + 16 <= b.len() {
            if i > limit {
                return None;
            }
            // SAFETY: i + 16 <= b.len(); dst has FAST_SLACK spare bytes
            let c = unsafe { v128_load(b.as_ptr().add(i) as *const v128) };
            unsafe { v128_store(dst.add(i - start) as *mut v128, c) };
            let lower = v128_and(u8x16_ge(c, u8x16_splat(b'a')), u8x16_le(c, u8x16_splat(b'z')));
            let digit = v128_and(u8x16_ge(c, u8x16_splat(b'0')), u8x16_le(c, u8x16_splat(b'9')));
            let dot = i8x16_eq(c, u8x16_splat(b'.'));
            let other = v128_or(i8x16_eq(c, u8x16_splat(b'-')), i8x16_eq(c, u8x16_splat(b'_')));
            let ok = v128_or(v128_or(lower, digit), v128_or(other, dot));
            let okm = i8x16_bitmask(ok) as u32;
            let mut dm = i8x16_bitmask(dot) as u32;
            if okm == 0xFFFF {
                if dm & ((dm << 1) | prev_dot) != 0 {
                    return None;
                }
                prev_dot = dm >> 15;
                i += 16;
                continue;
            }
            let k = (!okm).trailing_zeros();
            dm &= (1u32 << k) - 1;
            if dm & ((dm << 1) | prev_dot) != 0 {
                return None;
            }
            if k > 0 {
                prev_dot = (dm >> (k - 1)) & 1;
            }
            return if prev_dot != 0 { None } else { Some(i + k as usize) };
        }
    }
    loop {
        if i > limit {
            return None;
        }
        let c = match b.get(i) {
            None => break,
            Some(&c) => c,
        };
        // SAFETY: dst has FAST_SLACK spare bytes and the scan stops before limit
        unsafe { *dst.add(i - start) = c };
        if c == b'.' {
            if prev_dot != 0 {
                return None;
            }
            prev_dot = 1;
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_' {
            prev_dot = 0;
        } else {
            break;
        }
        i += 1;
    }
    if prev_dot != 0 {
        None
    } else {
        Some(i)
    }
}

/// Index of the next `\n` at or after `from`, or `b.len()`.
#[inline]
fn find_nl(b: &[u8], from: usize) -> usize {
    #[allow(unused_mut)]
    let mut i = from;
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        use core::arch::wasm32::*;
        while i + 16 <= b.len() {
            // SAFETY: in bounds
            let c = unsafe { v128_load(b.as_ptr().add(i) as *const v128) };
            let m = i8x16_bitmask(i8x16_eq(c, u8x16_splat(b'\n')));
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 16;
        }
    }
    match b[i..].iter().position(|&c| c == b'\n') {
        Some(p) => i + p,
        None => b.len(),
    }
}

fn is_ascii_fast(b: &[u8]) -> bool {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        use core::arch::wasm32::*;
        let mut acc = u8x16_splat(0);
        let mut i = 0;
        while i + 16 <= b.len() {
            // SAFETY: in bounds
            acc = v128_or(acc, unsafe { v128_load(b.as_ptr().add(i) as *const v128) });
            i += 16;
        }
        return i8x16_bitmask(acc) == 0 && b[i..].is_ascii();
    }
    #[allow(unreachable_code)]
    b.is_ascii()
}

struct Out {
    /// `head` reserved bytes, then the primary field's items (domain for
    /// classical lists, ip-cidr for bare ones), each `    - '...'\n`
    primary: Vec<u8>,
    primary_field: usize,
    others: [Vec<u8>; 5],
    counts: [usize; 5],
    /// output size in UTF-16 units (each item + newline), as in the JS version
    size: usize,
    entries: usize,
}

impl Out {
    #[inline]
    fn grow(&mut self, item_units: usize) -> Result<(), Error> {
        self.size += item_units + 1;
        if self.size > FILE_BYTES {
            return Err(Error::Conversion(format!("over scepter limit: file bytes > {}", FILE_BYTES)));
        }
        self.entries += 1;
        if self.entries > ENTRIES {
            return Err(Error::Conversion(format!("over scepter limit: entries > {}", ENTRIES)));
        }
        Ok(())
    }

    fn push(&mut self, field: usize, value: &str) -> Result<(), Error> {
        // `    - '<value with ' doubled>'`
        let quotes = value.bytes().filter(|&b| b == b'\'').count();
        let bytes = 8 + value.len() + quotes;
        if bytes > LINE_BYTES {
            return Err(Error::Conversion(format!(
                "over scepter limit: a line longer than {} bytes",
                LINE_BYTES
            )));
        }
        let units = 8 + utf16_len(value) + quotes;
        self.grow(units)?;
        let buf = if field == self.primary_field { &mut self.primary } else { &mut self.others[field] };
        buf.extend_from_slice(b"    - '");
        if quotes == 0 {
            buf.extend_from_slice(value.as_bytes());
        } else {
            for &b in value.as_bytes() {
                buf.push(b);
                if b == b'\'' {
                    buf.push(b'\'');
                }
            }
        }
        buf.extend_from_slice(b"'\n");
        self.counts[field] += 1;
        Ok(())
    }

    /// Fast path for the line starting at `pos`. On success the item is
    /// written and the index of the next line returned; on None nothing was
    /// committed and the line takes the general path.
    #[inline(always)]
    fn fast_line(&mut self, b: &[u8], pos: usize) -> Result<Option<usize>, Error> {
        let rest = &b[pos..];
        const W_DOMAIN_S: u64 = u64::from_le_bytes(*b"DOMAIN-S");
        const W_UFFIX: u64 = u64::from_le_bytes(*b"UFFIX,\0\0");
        const W_DOMAIN_COMMA: u64 = u64::from_le_bytes(*b"DOMAIN,\0");
        const MASK6: u64 = 0xFFFF_FFFF_FFFF;
        const MASK7: u64 = 0xFF_FFFF_FFFF_FFFF;
        // 8-byte compares instead of starts_with (small memcmp calls in wasm)
        let suffix = if rest.len() >= 16 {
            let w0 = u64::from_le_bytes(rest[..8].try_into().unwrap());
            if w0 == W_DOMAIN_S {
                let w1 = u64::from_le_bytes(rest[8..16].try_into().unwrap());
                if w1 & MASK6 != W_UFFIX {
                    return Ok(None);
                }
                true
            } else if w0 & MASK7 == W_DOMAIN_COMMA {
                false
            } else {
                return Ok(None);
            }
        } else if rest.starts_with(b"DOMAIN-SUFFIX,") {
            true
        } else if rest.starts_with(b"DOMAIN,") {
            false
        } else {
            return Ok(None);
        };
        let (plen, vstart) = if suffix { (9, pos + 14) } else { (7, pos + 7) };
        if self.primary.capacity() - self.primary.len() < FAST_SLACK {
            self.primary.reserve(FAST_SLACK.max(self.primary.len() / 4));
        }
        let len = self.primary.len();
        // the whole line (with an optional \r) must stay under LINE_BYTES - 16
        let limit = pos + LINE_BYTES - 16;
        // SAFETY: at least FAST_SLACK spare bytes; the value scan stops before
        // `limit`, so every write stays within the spare capacity
        let end = unsafe {
            let dst = self.primary.as_mut_ptr().add(len);
            // "    - '" then "+." for suffixes (the value overwrites byte 7 otherwise)
            std::ptr::write_unaligned(dst as *mut u64, u64::from_le_bytes(*b"    - '+"));
            *dst.add(8) = b'.';
            match scan_value(b, vstart, limit, dst.add(plen)) {
                None => return Ok(None),
                Some(e) => e,
            }
        };
        if end == vstart {
            return Ok(None);
        }
        let (line_end, next) = match b.get(end) {
            None => (end, end + 1),
            Some(b'\n') => (end, end + 1),
            Some(b'\r') => match b.get(end + 1) {
                None => (end + 1, end + 2),
                Some(b'\n') => (end + 1, end + 2),
                Some(_) => return Ok(None),
            },
            Some(_) => return Ok(None),
        };
        if line_end - pos >= LINE_BYTES - 16 {
            return Ok(None);
        }
        let vlen = end - vstart;
        let item = plen + vlen;
        self.grow(item + 1)?;
        // SAFETY: within the reserved spare capacity (see above)
        unsafe {
            let dst = self.primary.as_mut_ptr().add(len + item);
            *dst = b'\'';
            *dst.add(1) = b'\n';
            self.primary.set_len(len + item + 2);
        }
        self.counts[DOMAIN] += 1;
        Ok(Some(next))
    }
}

/// Convert a whole upstream list (raw bytes as fetched). The body is
/// `output.body[output.start..]`.
pub fn convert(input: &[u8], mode: Mode, source: &str) -> Result<Output, Error> {
    let text = if is_ascii_fast(input) {
        // SAFETY: ASCII is valid UTF-8
        unsafe { std::str::from_utf8_unchecked(input) }
    } else {
        std::str::from_utf8(input).map_err(|_| Error::InvalidUtf8)?
    };
    // TextDecoder drops one BOM, then the converter drops one more
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let b = text.as_bytes();

    // room for the header written in front of the items at the end
    let reserve = source.len() + 1200;
    let mut primary = Vec::with_capacity(reserve + b.len() + b.len() / 4 + FAST_SLACK);
    primary.resize(reserve, 0);
    let mut out = Out {
        primary,
        primary_field: if mode == Mode::Bare { CIDR } else { DOMAIN },
        others: Default::default(),
        counts: [0; 5],
        size: 0,
        entries: 0,
    };
    let mut skipped = Skipped::new();
    let mut keyword_bytes = 0usize;

    let mut pos = 0;
    let mut line_no = 0;
    // like split('\n'): a final (possibly empty) piece after the last \n
    while pos <= b.len() {
        line_no += 1;
        if mode == Mode::Classical {
            if let Some(next) = out.fast_line(b, pos)? {
                pos = next;
                continue;
            }
        }
        let end = find_nl(b, pos);
        let raw = &text[pos..end];
        pos = end + 1;
        let line = js_trim(raw);
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        match convert_line(line, mode) {
            Err(reason) => skipped.invalid(line_no, line, &reason),
            Ok(Line::Unsupported(t)) => skipped.unsupported(&t),
            Ok(Line::Reason(r)) => skipped.invalid(line_no, line, r),
            Ok(Line::Entry(field, value)) => {
                out.push(field, &value)?;
                if field == KEYWORD {
                    keyword_bytes += value.len();
                }
            }
        }
    }

    let over = |what: &str, n: usize, limit: usize| -> Result<(), Error> {
        if n > limit {
            Err(Error::Conversion(format!("over scepter limit: {} {} > {}", what, n, limit)))
        } else {
            Ok(())
        }
    };
    over("regexes", out.counts[REGEX], REGEXES)?;
    over("wildcards", out.counts[WILDCARD], WILDCARDS)?;
    over("keywords", out.counts[KEYWORD], KEYWORDS)?;
    over("keyword bytes", keyword_bytes, KEYWORD_BYTES)?;
    if out.entries == 0 {
        let why = skipped.summary();
        return Err(Error::Conversion(if why.is_empty() {
            "no usable entries".to_string()
        } else {
            format!("no usable entries ({})", why)
        }));
    }

    // parts.join('\n') + '\n' == head lines + "\n", then per field
    // "  <field>:\n" and its items (each already ends with "\n")
    let mut head = String::new();
    let _ = writeln!(head, "# converted from {}", source);
    let summary = skipped.summary();
    if !summary.is_empty() {
        let line = ascii_only(&format!("# skipped {}: {}", skipped.count(), summary));
        if line.len() > 1000 {
            head.push_str(&line[..1000]);
            head.push_str("...");
        } else {
            head.push_str(&line);
        }
        head.push('\n');
    }
    head.push_str("rule-set-version: 1\nentries:\n");
    let pf = out.primary_field;
    if out.counts[pf] > 0 {
        let _ = writeln!(head, "  {}:", FIELD_NAMES[pf]);
    }
    let mut body = out.primary;
    for (f, name) in FIELD_NAMES.iter().enumerate() {
        if f == pf || out.counts[f] == 0 {
            continue;
        }
        body.extend_from_slice(b"  ");
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b":\n");
        body.extend_from_slice(&out.others[f]);
    }
    let start = if head.len() <= reserve {
        let start = reserve - head.len();
        body[start..reserve].copy_from_slice(head.as_bytes());
        start
    } else {
        let mut v = head.into_bytes();
        v.extend_from_slice(&body[reserve..]);
        body = v;
        0
    };
    // the JS version checks the exact UTF-8 size only when body.length * 3
    // could be over; UTF-8 bytes <= 3 * UTF-16 units, so this is the same test
    over("file bytes", body.len() - start, FILE_BYTES)?;
    Ok(Output { body, start, skipped_header: skipped.header() })
}

// ---------------------------------------------------------------------------
// wasm ABI (no wasm-bindgen): JS writes `source ++ list` into the buffer from
// `input_alloc`, calls `run`, then reads `result_*` / `header_*`.
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "wasm32", not(target_feature = "simd128")))]
compile_error!("build the wasm with -C target-feature=+simd128 (conv/.cargo/config.toml; run cargo inside conv/)");

#[cfg(target_arch = "wasm32")]
mod abi {
    use super::*;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        /// bytes JS promised to write into INPUT's spare capacity
        static PENDING: Cell<usize> = const { Cell::new(0) };
        static RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static START: Cell<usize> = const { Cell::new(0) };
        static HEADER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// Spare buffer for `len` input bytes (JS writes them, then calls `run`).
    #[no_mangle]
    pub extern "C" fn input_alloc(len: usize) -> *mut u8 {
        INPUT.with(|b| {
            let mut b = b.borrow_mut();
            b.clear();
            b.reserve(len);
            PENDING.with(|p| p.set(len));
            b.as_mut_ptr()
        })
    }

    /// 0: ok (result = body, header = skipped header); 1: conversion error
    /// (result = message); 2: invalid UTF-8 in the list; 3: bad call
    /// (source not UTF-8 or longer than the input).
    #[no_mangle]
    pub extern "C" fn run(mode: u32, source_len: usize) -> u32 {
        let mut input = INPUT.with(|b| std::mem::take(&mut *b.borrow_mut()));
        let len = PENDING.with(|p| p.replace(0));
        assert!(len <= input.capacity());
        // SAFETY: JS wrote all `len` bytes into the spare capacity returned by
        // `input_alloc` (the usual "fill spare capacity, then set_len")
        unsafe { input.set_len(len) };
        let mode = if mode == 1 { Mode::Bare } else { Mode::Classical };
        START.with(|s| s.set(0));
        let (status, result, header) = match input.get(..source_len).map(std::str::from_utf8) {
            None | Some(Err(_)) => (3, Vec::new(), Vec::new()),
            Some(Ok(source)) => match convert(&input[source_len..], mode, source) {
                Ok(o) => {
                    START.with(|s| s.set(o.start));
                    (0, o.body, o.skipped_header.into_bytes())
                }
                Err(Error::Conversion(m)) => (1, m.into_bytes(), Vec::new()),
                Err(Error::InvalidUtf8) => (2, Vec::new(), Vec::new()),
            },
        };
        // keep the input allocation for the next request
        input.clear();
        INPUT.with(|b| *b.borrow_mut() = input);
        RESULT.with(|r| *r.borrow_mut() = result);
        HEADER.with(|h| *h.borrow_mut() = header);
        status
    }

    #[no_mangle]
    pub extern "C" fn result_ptr() -> *const u8 {
        RESULT.with(|r| r.borrow().as_ptr().wrapping_add(START.with(|s| s.get())))
    }
    #[no_mangle]
    pub extern "C" fn result_len() -> usize {
        RESULT.with(|r| r.borrow().len() - START.with(|s| s.get()))
    }
    #[no_mangle]
    pub extern "C" fn header_ptr() -> *const u8 {
        HEADER.with(|r| r.borrow().as_ptr())
    }
    #[no_mangle]
    pub extern "C" fn header_len() -> usize {
        HEADER.with(|r| r.borrow().len())
    }
    /// Free the result buffers after JS copied them out.
    #[no_mangle]
    pub extern "C" fn release() {
        START.with(|s| s.set(0));
        RESULT.with(|r| *r.borrow_mut() = Vec::new());
        HEADER.with(|r| *r.borrow_mut() = Vec::new());
    }
}
