#![forbid(unsafe_code)]
//! Secret scanner and masker (TK-SEC-001..005, ADR-0003).
//!
//! Zero external crates, zero `unsafe`, no backtracking regular expressions. The scan was quadratic in the
//! number of hits and of unfinished private-key headers (measured, ADR-0003 revisions v1.4.96 and v1.4.103),
//! and in unquoted assignments that run into each other (#171); the four causes are gone and the measured time now grows with the size of the input. That is a
//! measurement on the shapes tried, not a proof for every input; the caller's timeout still bounds a scan.
//! Protocol (stdin -> stdout, single JSON object):
//!   Input:  {"op": "scan" | "mask", "salt_hex": "<hex>", "text": "<string>", "int_max_str_digits": <n>}
//!           ("mask_batch" takes "texts": [...] instead of "text")
//!   Output: {"rule_version": "maz-secrets-rules-v6", "masked": "<string>", "hits": [...]}
//! int_max_str_digits is the caller's sys.get_int_max_str_digits(), 0 for none; without it, Python's default.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many digits an integer in a JWT payload may have before json.loads refuses it: the limit of the Python
/// that calls (int_max_str_digits in the request), so the two scanners read the same payloads on any setting.
/// Set once from the request before anything is scanned; 0 is no limit, as in Python.
static INT_MAX_STR_DIGITS: AtomicUsize = AtomicUsize::new(DEFAULT_INT_MAX_STR_DIGITS);
const DEFAULT_INT_MAX_STR_DIGITS: usize = 4300; // sys.int_info.default_max_str_digits

// Its own name, not the Python scanner's: a report must say which one ran (#109). v2 follows the Python rules.
const RULE_VERSION: &str = "maz-secrets-rules-v6"; // v5: quoted-key assigned_secret, general JWT, github_pat_;
// v6 (#214): Stripe and Slack keys, bearer tokens, names in camel case (apiKey, authToken) or with a dash (x-api-key)
const VALIDITY: &str = "assumed_valid";

// --- SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104, zero unsafe) ---

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for b in k_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

fn fingerprint(salt: &[u8], value: &str) -> String {
    let digest = hmac_sha256(salt, value.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or("invalid hex")?;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or("invalid hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

// --- the rules of toolkit/secrets_scan.py, rule by rule (RULES, its finders and _jwt_type) ----------------------
// The Python scanner is the definition: its RULES, matched as pattern.finditer matches them, in their order, a
// span that overlaps one an earlier rule found being left out, and one that is a placeholder too. Everything
// here is on characters, as Python's str is; the spans are turned into byte offsets at the end. The character
// classes are the ones Python's re gives these patterns, written out: `\s` is the 29 characters of str.isspace,
// IGNORECASE folds four characters beyond ASCII (U+0130 and U+0131 to i, U+017F to s, U+212A to k).

/// The letter a character is under IGNORECASE: an ASCII letter in lower case, the four that fold to one, or itself.
fn fold(c: char) -> char {
    match c {
        '\u{130}' | '\u{131}' => 'i',
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}

/// `[A-Za-z0-9_]`, the class of the boundaries _B and _E.
fn ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `[A-Za-z0-9_]` under IGNORECASE (assigned_secret, which compiles _B with it too).
fn ci_word(c: char) -> bool {
    let f = fold(c);
    f.is_ascii_alphanumeric() || f == '_'
}

/// A character of the name an assigned secret is given: `[A-Z0-9_-]` under IGNORECASE (v6 adds '-', so that
/// x-api-key is one name).
fn name_char(c: char) -> bool {
    ci_word(c) || c == '-'
}

/// `\s` of a str pattern: str.isspace().
fn py_space(c: char) -> bool {
    matches!(c as u32, 0x9..=0xd | 0x1c..=0x20 | 0x85 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f
                       | 0x205f | 0x3000)
}

/// `[A-Za-z0-9_-]`.
fn token(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn starts(t: &[char], i: usize, lit: &str) -> bool {
    let mut j = i;
    for c in lit.chars() {
        if j >= t.len() || t[j] != c {
            return false;
        }
        j += 1;
    }
    true
}

fn find(t: &[char], from: usize, lit: &str) -> Option<usize> {
    let first = lit.chars().next()?;
    (from..t.len()).find(|&i| t[i] == first && starts(t, i, lit))
}

/// The end of the run of characters `keep` takes, from `i`.
fn run(t: &[char], mut i: usize, keep: impl Fn(char) -> bool) -> usize {
    while i < t.len() && keep(t[i]) {
        i += 1;
    }
    i
}

/// `_B` before `i`: the character before is no `[A-Za-z0-9_]`.
fn boundary(t: &[char], i: usize) -> bool {
    i == 0 || !ascii_word(t[i - 1])
}

/// One match of a rule: the span of its group, and the end of the whole match (where the next search starts).
type Found = (usize, usize, usize, usize); // group start, group end, match start, match end

/// `-----BEGIN [A-Z ]*PRIVATE KEY-----` or `-----END …` at i: the end of the line, or None. `[A-Z ]*` runs to the
/// end of its stretch, and "PRIVATE KEY" is made of the same characters, so it must end that stretch.
fn pem_line(t: &[char], i: usize, start: &str) -> Option<usize> {
    if !starts(t, i, start) {
        return None;
    }
    let q = i + start.chars().count();
    let r = run(t, q, |c| c.is_ascii_uppercase() || c == ' ');
    if r >= q + 11 && starts(t, r - 11, "PRIVATE KEY") && starts(t, r, "-----") {
        Some(r + 5)
    } else {
        None
    }
}

fn private_keys(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(begin) = find(t, at, "-----BEGIN ") {
        let Some(head) = pem_line(t, begin, "-----BEGIN ") else {
            at = begin + 1;
            continue;
        };
        let mut end = find(t, head, "-----END ");
        let mut tail = None;
        while let Some(e) = end {
            if let Some(x) = pem_line(t, e, "-----END ") {
                tail = Some(x);
                break;
            }
            end = find(t, e + 1, "-----END ");
        }
        let Some(tail) = tail else { return out }; // no end line: no later header has one either
        out.push((begin, tail, begin, tail));
        at = tail;
    }
    out
}

/// `sb_secret_[A-Za-z0-9_-]{16,}`, with no boundary.
fn supabase_secrets(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "sb_secret_") {
        let r = run(t, s + 10, token);
        if r - (s + 10) >= 16 {
            out.push((s, r, s, r));
            at = r;
        } else {
            at = s + 1;
        }
    }
    out
}

/// `_B sbp_[A-Za-z0-9_]{20,}`: a Supabase personal access token (#182).
fn supabase_access_tokens(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "sbp_") {
        let r = if boundary(t, s) { run(t, s + 4, |c| c.is_ascii_alphanumeric() || c == '_') } else { s + 4 };
        if r - (s + 4) >= 20 {
            out.push((s, r, s, r));
            at = r;
        } else {
            at = s + 1;
        }
    }
    out
}

/// `_B sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}`. The prefixes are of the same characters, so the match is the
/// whole stretch after "sk-" whenever that stretch is long enough, with or without a prefix.
fn openai_keys(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "sk-") {
        let r = if boundary(t, s) { run(t, s + 3, token) } else { s + 3 }; // _B first, as the pattern has it
        if r - (s + 3) >= 20 {
            out.push((s, r, s, r));
            at = r;
        } else {
            at = s + 1;
        }
    }
    out
}

/// `_B AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])`.
fn google_keys(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "AIza") {
        let e = s + 39;
        if boundary(t, s) && e <= t.len() && t[s + 4..e].iter().all(|&c| token(c)) && (e == t.len() || !token(t[e])) {
            out.push((s, e, s, e));
            at = e;
        } else {
            at = s + 1;
        }
    }
    out
}

/// `_B (?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})`.
fn github_tokens(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = (at..t.len()).find(|&i| t[i] == 'g') {
        if boundary(t, s) {
            if s + 3 < t.len() && t[s + 1] == 'h' && matches!(t[s + 2], 'p' | 'o' | 'u' | 's' | 'r') && t[s + 3] == '_' {
                let r = run(t, s + 4, |c| c.is_ascii_alphanumeric());
                if r - (s + 4) >= 20 {
                    out.push((s, r, s, r));
                    at = r;
                    continue;
                }
            } else if starts(t, s, "github_pat_") {
                let r = run(t, s + 11, |c| c.is_ascii_alphanumeric() || c == '_');
                if r - (s + 11) >= 22 {
                    out.push((s, r, s, r));
                    at = r;
                    continue;
                }
            }
        }
        at = s + 1;
    }
    out
}

/// `_B AKIA[0-9A-Z]{16}_E`.
fn aws_keys(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "AKIA") {
        let e = s + 20;
        if boundary(t, s) && e <= t.len() && t[s + 4..e].iter().all(|&c| c.is_ascii_digit() || c.is_ascii_uppercase())
            && (e == t.len() || !ascii_word(t[e]))
        {
            out.push((s, e, s, e));
            at = e;
        } else {
            at = s + 1;
        }
    }
    out
}

/// `_B [sr]k_(?:live|test)_[A-Za-z0-9]{16,}` (v6).
fn stripe_keys(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = (at..t.len()).find(|&i| matches!(t[i], 's' | 'r')) {
        if boundary(t, s) && starts(t, s + 1, "k_") && (starts(t, s + 3, "live_") || starts(t, s + 3, "test_")) {
            let r = run(t, s + 8, |c| c.is_ascii_alphanumeric());
            if r - (s + 8) >= 16 {
                out.push((s, r, s, r));
                at = r;
                continue;
            }
        }
        at = s + 1;
    }
    out
}

/// `_B xox[abprs]-[A-Za-z0-9-]{10,}` (v6).
fn slack_tokens(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = find(t, at, "xox") {
        if boundary(t, s) && s + 4 < t.len() && matches!(t[s + 3], 'a' | 'b' | 'p' | 'r' | 's') && t[s + 4] == '-' {
            let r = run(t, s + 5, |c| c.is_ascii_alphanumeric() || c == '-');
            if r - (s + 5) >= 10 {
                out.push((s, r, s, r));
                at = r;
                continue;
            }
        }
        at = s + 1;
    }
    out
}

/// Whether t holds lit at i, compared as IGNORECASE does (lit is lower-case ASCII).
fn starts_folded(t: &[char], i: usize, lit: &str) -> bool {
    lit.chars().enumerate().all(|(k, c)| i + k < t.len() && fold(t[i + k]) == c)
}

/// Whether a JWT stands at i and the token of `ends` stops right after it: `(?i)[C]{8,}\.[C]{8,}\.[C]{10,}(?![T])`,
/// C = [A-Za-z0-9_-], T the token characters. A bearer token that is a JWT is left to the jwt rule (anon keys).
fn jwt_at(t: &[char], i: usize, ends: impl Fn(char) -> bool) -> bool {
    let part = |c: char| fold(c).is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let e1 = run(t, i, part);
    if e1 - i < 8 || e1 >= t.len() || t[e1] != '.' {
        return false;
    }
    let e2 = run(t, e1 + 1, part);
    if e2 - (e1 + 1) < 8 || e2 >= t.len() || t[e2] != '.' {
        return false;
    }
    let e3 = run(t, e2 + 1, part);
    e3 - (e2 + 1) >= 10 && (e3 == t.len() || !ends(t[e3]))
}

/// `(?i)_B authorization["']?[ \t]*[:=][ \t]*["']?bearer[ \t]+(?!JWT)([A-Za-z0-9._~+/-]{16,}=*)`, group 1 (v6), JWT
/// as jwt_at reads it. Every part is followed by a character it excludes, so a start fails or matches in one reading.
fn bearer_tokens(t: &[char]) -> Vec<Found> {
    let blank = |c: char| matches!(c, ' ' | '\t');
    let quote = |c: char| matches!(c, '"' | '\'');
    let token_char = |c: char| fold(c).is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+' | '/' | '-');
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s) = (at..t.len()).find(|&i| fold(t[i]) == 'a' && (i == 0 || !ci_word(t[i - 1]))) {
        let mut matched = None;
        if starts_folded(t, s, "authorization") {
            let mut i = s + 13;
            if i < t.len() && quote(t[i]) {
                i += 1;
            }
            i = run(t, i, blank);
            if i < t.len() && matches!(t[i], ':' | '=') {
                i = run(t, i + 1, blank);
                if i < t.len() && quote(t[i]) {
                    i += 1;
                }
                if starts_folded(t, i, "bearer") {
                    let v = run(t, i + 6, blank);
                    if v > i + 6 && !jwt_at(t, v, token_char) {
                        let e = run(t, v, token_char);
                        if e - v >= 16 {
                            let e = run(t, e, |c| c == '=');
                            matched = Some((v, e, s, e));
                        }
                    }
                }
            }
        }
        match matched {
            Some(found) => {
                out.push(found);
                at = found.3;
            }
            None => at = s + 1,
        }
    }
    out
}

/// `(?<![C])[C]{8,}\.[C]{8,}\.[C]{10,}`, C = [A-Za-z0-9_-].
/// Each maximal token run is visited at most three times, so the scan is linear in the text length.
fn jwts(t: &[char]) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(s1) = (at..t.len()).find(|&i| token(t[i])) {
        let e1 = run(t, s1, token);
        if e1 - s1 >= 8 && e1 < t.len() && t[e1] == '.' {
            let s2 = e1 + 1;
            let e2 = run(t, s2, token);
            if e2 - s2 >= 8 && e2 < t.len() && t[e2] == '.' {
                let s3 = e2 + 1;
                let e3 = run(t, s3, token);
                if e3 - s3 >= 10 {
                    out.push((s1, e3, s1, e3));
                    at = e3;
                    continue;
                }
            }
            at = e1 + 1;
            continue;
        }
        at = if e1 < t.len() && t[e1] == '.' { e1 + 1 } else { e1 };
    }
    out
}

/// `_B (?i:[a-z][a-z0-9+.-]*)://[^\s:/@'"]+:([^\s@/'"]{4,})@`, group 1. Every start of a scheme in one stretch
/// reaches the same end, and what follows decides alone: the earliest start is the match.
fn connection_passwords(t: &[char]) -> Vec<Found> {
    let scheme = |c: char| {
        let f = fold(c);
        f.is_ascii_lowercase() || f.is_ascii_digit() || matches!(f, '+' | '.' | '-')
    };
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let Some(s) = (at..t.len()).find(|&i| fold(t[i]).is_ascii_lowercase() && boundary(t, i)) else { break };
        let end = run(t, s + 1, scheme);
        let mut matched = None;
        if starts(t, end, "://") {
            let u = run(t, end + 3, |c| !(py_space(c) || matches!(c, ':' | '/' | '@' | '\'' | '"')));
            if u > end + 3 && u < t.len() && t[u] == ':' {
                let w = run(t, u + 1, |c| !(py_space(c) || matches!(c, '@' | '/' | '\'' | '"')));
                if w - (u + 1) >= 4 && w < t.len() && t[w] == '@' {
                    matched = Some((u + 1, w, s, w + 1));
                }
            }
        }
        match matched {
            Some(found) => {
                out.push(found);
                at = found.3;
            }
            None => at = end,
        }
    }
    out
}

// v6: an '_' of a word stands for '_' or '-' (private-key, x-api-key), and camel case runs words together (apiKey)
const KEYWORDS: [&str; 15] = ["secret", "password", "passwd", "private_key", "privatekey", "access_token",
                              "accesstoken", "api_key", "apikey", "auth_token", "authtoken", "service_role_key",
                              "service_rolekey", "servicerole_key", "servicerolekey"];

/// Whether a word of KEYWORDS stands at i, before e: `(?i)SECRET|…|API[_-]KEY|…`.
fn word_at(t: &[char], i: usize, e: usize, w: &[char]) -> bool {
    i + w.len() <= e
        && (0..w.len()).all(|k| if w[k] == '_' { matches!(t[i + k], '_' | '-') } else { fold(t[i + k]) == w[k] })
}

/// `(?i)_B[A-Z0-9_]*(?:SECRET|…)[A-Z0-9_]*["']?\s*[:=]\s*["']([^"'\s<>]{12,})["']`, group 1: a whole name holding
/// one of its words, an optional closing quote (JSON/dict keys), and the assignment after it. _B is compiled with IGNORECASE too.
fn assigned_secrets(t: &[char]) -> Vec<Found> {
    let words: Vec<Vec<char>> = KEYWORDS.iter().map(|w| w.chars().collect()).collect();
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let Some(s) = (at..t.len()).find(|&i| name_char(t[i]) && (i == 0 || !name_char(t[i - 1]))) else { break };
        let e = run(t, s, name_char);
        let named = (s..e).any(|i| words.iter().any(|w| word_at(t, i, e, w)));
        let mut matched = None;
        if named {
            let k = if e < t.len() && matches!(t[e], '"' | '\'') { e + 1 } else { e };
            let j = run(t, k, py_space);
            if j < t.len() && matches!(t[j], ':' | '=') {
                let q = run(t, j + 1, py_space);
                if q < t.len() && matches!(t[q], '"' | '\'') {
                    let v = run(t, q + 1, |c| !(matches!(c, '"' | '\'' | '<' | '>') || py_space(c)));
                    if v - (q + 1) >= 12 && v < t.len() && matches!(t[v], '"' | '\'') {
                        matched = Some((q + 1, v, s, v + 1));
                    }
                }
            }
        }
        match matched {
            Some(found) => {
                out.push(found);
                at = found.3;
            }
            None => at = e,
        }
    }
    out
}

/// `(?i)_B[A-Z0-9_]*(?:SECRET|…)[A-Z0-9_]*[ \t]*=[ \t]*([^\s"'<>()\[\]{}$,;#]{12,})(?=[ \t]*(?:#|\r|\n|$))`, group 1.
/// The value class holds '=' and every name character, so in "SECRET=SECRET=…SECRET= x" every name would read the
/// same value to the same end again (#171). Read from anywhere in a stretch, a value ends at the same place, and
/// what follows that end decides alone whether the line ends there: the last stretch read is kept.
fn assigned_secrets_unquoted(t: &[char]) -> Vec<Found> {
    let words: Vec<Vec<char>> = KEYWORDS.iter().map(|w| w.chars().collect()).collect();
    let mut out = Vec::new();
    let mut at = 0;
    let mut last: Option<(usize, usize, bool)> = None; // where the last stretch was read from, its end, the line test
    loop {
        let Some(s) = (at..t.len()).find(|&i| name_char(t[i]) && (i == 0 || !name_char(t[i - 1]))) else { break };
        let e = run(t, s, name_char);
        let named = (s..e).any(|i| words.iter().any(|w| word_at(t, i, e, w)));
        let mut matched = None;
        if named {
            let j = run(t, e, |c| matches!(c, ' ' | '\t'));
            if j < t.len() && t[j] == '=' {
                let v0 = run(t, j + 1, |c| matches!(c, ' ' | '\t'));
                let (v1, ends_line) = match last {
                    Some((first, end, ends_line)) if first <= v0 && v0 <= end => (end, ends_line),
                    _ => {
                        let v1 = run(t, v0, |c| {
                            !(py_space(c)
                                || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '$' | ',' | ';' | '#'))
                        });
                        let k = run(t, v1, |c| matches!(c, ' ' | '\t'));
                        let ends_line = k == t.len() || matches!(t[k], '#' | '\r' | '\n');
                        last = Some((v0, v1, ends_line));
                        (v1, ends_line)
                    }
                };
                if v1 - v0 >= 12 && ends_line {
                    matched = Some((v0, v1, s, v1));
                }
            }
        }
        match matched {
            Some(found) => {
                out.push(found);
                at = found.3;
            }
            None => at = e,
        }
    }
    out
}

// --- _jwt_type: base64.urlsafe_b64decode, then json.loads of the bytes, as Python has them ----------------------

/// base64.urlsafe_b64decode(body + padding): None where Python raises (a length one more than a multiple of four,
/// a character outside the alphabet). The bits left over at the end are dropped, as Python drops them.
fn b64url(body: &[char]) -> Option<Vec<u8>> {
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in body {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '-' => 62,
            '_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// json.loads(bytes) decodes with json.detect_encoding and 'surrogatepass': the code points, surrogates allowed,
/// or None where Python raises UnicodeDecodeError.
fn json_text(b: &[u8]) -> Option<Vec<u32>> {
    let units = |b: &[u8], size: usize, big: bool| -> Option<Vec<u32>> {
        if b.len() % size != 0 {
            return None;
        }
        Some(b.chunks(size).map(|c| {
            let mut v = 0u32;
            for k in 0..size {
                let byte = if big { c[k] } else { c[size - 1 - k] } as u32;
                v = (v << 8) | byte;
            }
            v
        }).collect())
    };
    let utf16 = |b: &[u8], big: bool| -> Option<Vec<u32>> {
        let u = units(b, 2, big)?;
        let mut out = Vec::with_capacity(u.len());
        let mut i = 0;
        while i < u.len() {
            let x = u[i];
            if (0xd800..0xdc00).contains(&x) && i + 1 < u.len() && (0xdc00..0xe000).contains(&u[i + 1]) {
                out.push(0x10000 + ((x - 0xd800) << 10) + (u[i + 1] - 0xdc00));
                i += 2;
            } else {
                out.push(x); // surrogatepass keeps a lone surrogate
                i += 1;
            }
        }
        Some(out)
    };
    let utf32 = |b: &[u8], big: bool| -> Option<Vec<u32>> {
        let u = units(b, 4, big)?;
        if u.iter().any(|&x| x > 0x10ffff) { None } else { Some(u) }
    };
    let starts_with = |p: &[u8]| b.starts_with(p);
    if starts_with(&[0, 0, 0xfe, 0xff]) {
        return utf32(&b[4..], true);
    }
    if starts_with(&[0xff, 0xfe, 0, 0]) {
        return utf32(&b[4..], false);
    }
    if starts_with(&[0xfe, 0xff]) {
        return utf16(&b[2..], true);
    }
    if starts_with(&[0xff, 0xfe]) {
        return utf16(&b[2..], false);
    }
    if starts_with(&[0xef, 0xbb, 0xbf]) {
        return utf8_surrogatepass(&b[3..]);
    }
    if b.len() >= 4 {
        if b[0] == 0 {
            return if b[1] != 0 { utf16(b, true) } else { utf32(b, true) };
        }
        if b[1] == 0 {
            return if b[2] != 0 || b[3] != 0 { utf16(b, false) } else { utf32(b, false) };
        }
    } else if b.len() == 2 {
        if b[0] == 0 {
            return utf16(b, true);
        }
        if b[1] == 0 {
            return utf16(b, false);
        }
    }
    utf8_surrogatepass(b)
}

/// UTF-8 as Python decodes it with 'surrogatepass': strict, except that an encoded surrogate is taken.
fn utf8_surrogatepass(b: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let x = b[i] as u32;
        let (len, min, init) = match x {
            0x00..=0x7f => (1, 0, x),
            0xc2..=0xdf => (2, 0x80, x & 0x1f),
            0xe0..=0xef => (3, 0x800, x & 0x0f),
            0xf0..=0xf4 => (4, 0x10000, x & 0x07),
            _ => return None,
        };
        if i + len > b.len() {
            return None;
        }
        let mut v = init;
        for k in 1..len {
            let c = b[i + k] as u32;
            if c & 0xc0 != 0x80 {
                return None;
            }
            v = (v << 6) | (c & 0x3f);
        }
        if v < min || v > 0x10ffff {
            return None;
        }
        out.push(v);
        i += len;
    }
    Some(out)
}

/// What the JSON grammar of Python's json module reads, kept only as far as _jwt_type needs it.
enum Json {
    Str(Vec<u32>),
    Object(Option<Option<Vec<u32>>>), // the value of its last "role" key: a string, or something else
    Other,
}

/// How deep the JSON of a JWT payload is read: secrets_scan.MAX_DEPTH. A value that starts inside more open
/// arrays and objects fails the scan here and in the built-in scanner alike (TK-SEC-002, ADR-0003); how deep
/// Python's json.loads itself reads depends on the Python version, so it is not the limit.
const MAX_DEPTH: usize = 900;

/// A JWT payload nested deeper than MAX_DEPTH: the scan of the text fails.
#[derive(Debug, PartialEq, Eq)]
struct TooDeep;

struct PyJson<'a> {
    t: &'a [u32],
    i: usize,
    depth: usize,
    too_deep: bool, // the reading stopped at MAX_DEPTH, not at something Python would refuse
}

impl PyJson<'_> {
    fn ws(&mut self) {
        while self.i < self.t.len() && matches!(self.t[self.i], 0x20 | 0x9 | 0xa | 0xd) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str) -> bool {
        let w: Vec<u32> = word.chars().map(|c| c as u32).collect();
        if self.t[self.i..].starts_with(&w) {
            self.i += w.len();
            true
        } else {
            false
        }
    }

    fn string(&mut self) -> Option<Vec<u32>> {
        self.i += 1; // the opening quote
        let mut out = Vec::new();
        loop {
            let c = *self.t.get(self.i)?;
            self.i += 1;
            match c {
                0x22 => return Some(out),
                0x5c => {
                    let e = *self.t.get(self.i)?;
                    self.i += 1;
                    let v = match e {
                        0x22 => 0x22, 0x5c => 0x5c, 0x2f => 0x2f, 0x62 => 0x8, 0x66 => 0xc, 0x6e => 0xa, 0x72 => 0xd,
                        0x74 => 0x9,
                        0x75 => {
                            let mut v = self.hex4()?;
                            if (0xd800..0xdc00).contains(&v) && self.t.get(self.i) == Some(&0x5c)
                                && self.t.get(self.i + 1) == Some(&0x75)
                            {
                                let save = self.i;
                                self.i += 2;
                                match self.hex4() {
                                    Some(low) if (0xdc00..0xe000).contains(&low) => {
                                        v = 0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                                    }
                                    _ => self.i = save,
                                }
                            }
                            v
                        }
                        _ => return None,
                    };
                    out.push(v);
                }
                c if c < 0x20 => return None, // strict: no control character in a string
                c => out.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0;
        for _ in 0..4 {
            let d = char::from_u32(*self.t.get(self.i)?)?.to_digit(16)?;
            v = (v << 4) | d;
            self.i += 1;
        }
        Some(v)
    }

    fn number(&mut self) -> Option<()> {
        let digit = |t: &[u32], i: usize| i < t.len() && (0x30..=0x39).contains(&t[i]);
        let start = self.i;
        if self.t.get(self.i) == Some(&0x2d) {
            self.i += 1;
        }
        if !digit(self.t, self.i) {
            return None;
        }
        let int_start = self.i;
        if self.t[self.i] == 0x30 {
            self.i += 1;
        } else {
            while digit(self.t, self.i) {
                self.i += 1;
            }
        }
        let int_digits = self.i - int_start;
        let mut float = false;
        if self.t.get(self.i) == Some(&0x2e) && digit(self.t, self.i + 1) {
            float = true;
            self.i += 1;
            while digit(self.t, self.i) {
                self.i += 1;
            }
        }
        if matches!(self.t.get(self.i), Some(&0x65) | Some(&0x45)) {
            let mut j = self.i + 1;
            if matches!(self.t.get(j), Some(&0x2b) | Some(&0x2d)) {
                j += 1;
            }
            if digit(self.t, j) {
                float = true;
                self.i = j;
                while digit(self.t, self.i) {
                    self.i += 1;
                }
            }
        }
        // an integer of more digits than the caller's limit is refused by int() (INT_MAX_STR_DIGITS)
        let limit = INT_MAX_STR_DIGITS.load(Ordering::Relaxed);
        if !float && limit != 0 && int_digits > limit {
            return None;
        }
        let _ = start;
        Some(())
    }

    fn value(&mut self) -> Option<Json> {
        if self.depth > MAX_DEPTH {
            self.too_deep = true;
            return None;
        }
        let c = *self.t.get(self.i)?;
        match c {
            0x22 => self.string().map(Json::Str),
            0x7b => {
                self.depth += 1;
                self.i += 1;
                let mut role = None;
                self.ws();
                if self.t.get(self.i) == Some(&0x7d) {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(Json::Object(role));
                }
                loop {
                    if self.t.get(self.i) != Some(&0x22) {
                        return None;
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.t.get(self.i) != Some(&0x3a) {
                        return None;
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value()?;
                    if key == "role".chars().map(|c| c as u32).collect::<Vec<_>>() {
                        role = Some(match v { Json::Str(s) => Some(s), _ => None });
                    }
                    self.ws();
                    match self.t.get(self.i) {
                        Some(&0x2c) => {
                            self.i += 1;
                            self.ws();
                        }
                        Some(&0x7d) => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(Json::Object(role));
                        }
                        _ => return None,
                    }
                }
            }
            0x5b => {
                self.depth += 1;
                self.i += 1;
                self.ws();
                if self.t.get(self.i) == Some(&0x5d) {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(Json::Other);
                }
                loop {
                    self.value()?;
                    self.ws();
                    match self.t.get(self.i) {
                        Some(&0x2c) => {
                            self.i += 1;
                            self.ws();
                        }
                        Some(&0x5d) => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(Json::Other);
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                for word in ["null", "true", "false", "NaN", "Infinity", "-Infinity"] {
                    if self.lit(word) {
                        return Some(Json::Other);
                    }
                }
                self.number().map(|_| Json::Other)
            }
        }
    }
}

/// _jwt_type: "supabase_service_role_jwt" when the payload, the second part of the token, is a JSON object whose
/// "role" is "service_role"; None otherwise (the token is left alone, IGNORED); TooDeep when the payload is
/// nested deeper than MAX_DEPTH, where what Python decides is not known here.
fn jwt_type(token: &[char]) -> Result<Option<&'static str>, TooDeep> {
    let mut too_deep = false;
    let kind = jwt_kind(token, &mut too_deep);
    if too_deep { Err(TooDeep) } else { Ok(kind) }
}

fn jwt_kind(token: &[char], too_deep: &mut bool) -> Option<&'static str> {
    let first = token.iter().position(|&c| c == '.')?;
    let rest = &token[first + 1..];
    let body = &rest[..rest.iter().position(|&c| c == '.').unwrap_or(rest.len())];
    let text = json_text(&b64url(body)?)?;
    let mut p = PyJson { t: &text, i: 0, depth: 0, too_deep: false };
    p.ws();
    let v = p.value();
    *too_deep = p.too_deep;
    let v = v?;
    p.ws();
    if p.i != text.len() {
        return None;
    }
    let service_role: Vec<u32> = "service_role".chars().map(|c| c as u32).collect();
    match v {
        Json::Object(Some(Some(role))) if role == service_role => Some("supabase_service_role_jwt"),
        _ => None,
    }
}

fn is_placeholder(s: &[char]) -> bool {
    // <SECRET:[a-z_]+:fp=[0-9a-f]{16}>
    if s.len() < 8 + 1 + 4 + 16 + 1 || !starts(s, 0, "<SECRET:") || s[s.len() - 1] != '>' {
        return false;
    }
    let fp = &s[s.len() - 17..s.len() - 1];
    let kind = &s[8..s.len() - 21];
    starts(s, s.len() - 21, ":fp=") && !kind.is_empty() && kind.iter().all(|&c| c.is_ascii_lowercase() || c == '_')
        && fp.iter().all(|&c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// The secrets of a text as (byte start, byte end, type), in order of their start; TooDeep when a JWT payload in
/// it is nested deeper than MAX_DEPTH.
fn find_spans(text: &str) -> Result<Vec<(usize, usize, &'static str)>, TooDeep> {
    let t: Vec<char> = text.chars().collect();
    let mut offsets: Vec<usize> = text.char_indices().map(|(b, _)| b).collect();
    offsets.push(text.len());
    let rules: [(&'static str, fn(&[char]) -> Vec<Found>); 14] = [
        ("private_key", private_keys), ("supabase_secret", supabase_secrets),
        ("supabase_access_token", supabase_access_tokens), ("openai_key", openai_keys),
        ("google_api_key", google_keys), ("github_token", github_tokens), ("aws_access_key", aws_keys),
        ("stripe_key", stripe_keys), ("slack_token", slack_tokens), ("jwt", jwts), ("bearer_token", bearer_tokens),
        ("connection_password", connection_passwords), ("assigned_secret", assigned_secrets),
        ("assigned_secret_unquoted", assigned_secrets_unquoted),
    ];
    // The spans found do not overlap, so ordered by start they are ordered by end too: only the last one that
    // starts before a new one ends can overlap it.
    let mut found: Vec<(usize, usize, &'static str)> = Vec::new();
    for (kind, rule) in rules {
        for (start, end, ws, we) in rule(&t) {
            let kind = if kind == "jwt" {
                match jwt_type(&t[ws..we])? {
                    Some(k) => k,
                    None => continue,
                }
            } else {
                kind
            };
            let before = found.partition_point(|s| s.0 < end);
            if is_placeholder(&t[start..end]) || (before > 0 && found[before - 1].1 > start) {
                continue;
            }
            found.insert(before, (start, end, kind));
        }
    }
    Ok(found.into_iter().map(|(s, e, k)| (offsets[s], offsets[e], k)).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    start: usize,
    end: usize,
    kind: &'static str,
    line: usize,
    fp: String,
}

fn mask_text(salt: &[u8], text: &str) -> Result<(String, Vec<Hit>), TooDeep> {
    let spans = find_spans(text)?;
    let mut out = String::with_capacity(text.len());
    let mut hits = Vec::with_capacity(spans.len());
    let mut at = 0;
    let mut line = 1;
    let mut counted = 0; // the lines up to here are counted: the spans come in order, so no line is counted twice
    for (start, end, kind) in spans {
        line += text.as_bytes()[counted..start].iter().filter(|&&b| b == b'\n').count();
        counted = start;
        let fp = fingerprint(salt, &text[start..end]);
        out.push_str(&text[at..start]);
        out.push_str(&format!("<SECRET:{}:fp={}>", kind, fp));
        at = end;
        hits.push(Hit { start, end, kind, line, fp });
    }
    out.push_str(&text[at..]);
    Ok((out, hits))
}

/// Exit status 3: a JWT payload nested deeper than MAX_DEPTH; nothing is written to stdout, the scan failed.
fn masked_or_exit(salt: &[u8], text: &str) -> (String, Vec<Hit>) {
    match mask_text(salt, text) {
        Ok(found) => found,
        Err(TooDeep) => {
            let _ = writeln!(io::stderr(), "a JWT payload is nested deeper than {} levels", MAX_DEPTH);
            std::process::exit(3);
        }
    }
}

// --- Top-level JSON parser for stdio protocol (no substring collision) ---

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug)]
enum JsonVal {
    Num(usize),
    Str(String),
    Arr(Vec<String>),
}

struct JsonParser<'a> {
    chars: Vec<char>,
    pos: usize,
    _marker: std::marker::PhantomData<&'a str>,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { chars: input.chars().collect(), pos: 0, _marker: std::marker::PhantomData }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.pos >= self.chars.len() || self.chars[self.pos] != '"' {
            return Err("expected '\"'".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            self.pos += 1;
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    if self.pos >= self.chars.len() { return Err("unterminated escape".into()); }
                    let esc = self.chars[self.pos];
                    self.pos += 1;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\x08'),
                        'f' => out.push('\x0c'),
                        'u' => {
                            if self.pos + 4 > self.chars.len() { return Err("short \\u escape".into()); }
                            let hex: String = self.chars[self.pos..self.pos + 4].iter().collect();
                            self.pos += 4;
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| "bad \\u hex")?;
                            if (0xD800..=0xDBFF).contains(&code)
                                && self.pos + 6 <= self.chars.len()
                                && self.chars[self.pos] == '\\'
                                && self.chars[self.pos + 1] == 'u'
                            {
                                let lo_hex: String = self.chars[self.pos + 2..self.pos + 6].iter().collect();
                                let lo = u32::from_str_radix(&lo_hex, 16).map_err(|_| "bad surrogate")?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err("invalid low surrogate".into());
                                }
                                self.pos += 6;
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (lo - 0xDC00));
                                out.push(char::from_u32(combined).ok_or("invalid surrogate")?);
                            } else {
                                out.push(char::from_u32(code).ok_or("invalid unicode")?);
                            }
                        }
                        _ => return Err("unknown escape".into()),
                    }
                }
                other => out.push(other),
            }
        }
        Err("unterminated string".into())
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, String> {
        self.skip_ws();
        if self.pos >= self.chars.len() || self.chars[self.pos] != '[' {
            return Err("expected '['".into());
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.chars.len() { return Err("unterminated array".into()); }
            if self.chars[self.pos] == ']' {
                self.pos += 1;
                return Ok(items);
            }
            items.push(self.parse_string()?);
            self.skip_ws();
            if self.pos < self.chars.len() && self.chars[self.pos] == ',' {
                self.pos += 1;
            } else if self.pos < self.chars.len() && self.chars[self.pos] == ']' {
                self.pos += 1;
                return Ok(items);
            } else {
                return Err("expected ',' or ']'".into());
            }
        }
    }

    fn parse_top_object(&mut self) -> Result<Vec<(String, JsonVal)>, String> {
        self.skip_ws();
        if self.pos >= self.chars.len() || self.chars[self.pos] != '{' {
            return Err("expected '{'".into());
        }
        self.pos += 1;
        let mut fields = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.chars.len() { return Err("unterminated object".into()); }
            if self.chars[self.pos] == '}' {
                self.pos += 1;
                return Ok(fields);
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.chars.len() || self.chars[self.pos] != ':' {
                return Err("expected ':'".into());
            }
            self.pos += 1;
            self.skip_ws();
            if self.pos >= self.chars.len() { return Err("expected value".into()); }
            let val = match self.chars[self.pos] {
                '"' => JsonVal::Str(self.parse_string()?),
                '[' => JsonVal::Arr(self.parse_string_array()?),
                c if c.is_ascii_digit() => {
                    let start = self.pos;
                    while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    let digits: String = self.chars[start..self.pos].iter().collect();
                    JsonVal::Num(digits.parse().map_err(|_| "number out of range".to_string())?)
                }
                _ => return Err("unsupported value type".into()),
            };
            fields.push((key, val));
            self.skip_ws();
            if self.pos < self.chars.len() && self.chars[self.pos] == ',' {
                self.pos += 1;
            } else if self.pos < self.chars.len() && self.chars[self.pos] == '}' {
                self.pos += 1;
                return Ok(fields);
            } else {
                return Err("expected ',' or '}'".into());
            }
        }
    }
}

fn format_hits(hits: &[Hit]) -> String {
    let mut hits_json = String::from("[");
    for (idx, h) in hits.iter().enumerate() {
        if idx > 0 { hits_json.push(','); }
        hits_json.push_str(&format!(
            "{{\"type\":{},\"line\":{},\"fingerprint\":{},\"rule_version\":{},\"validity\":{}}}",
            json_escape(h.kind),
            h.line,
            json_escape(&h.fp),
            json_escape(RULE_VERSION),
            json_escape(VALIDITY),
        ));
    }
    hits_json.push(']');
    hits_json
}

fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2);
    }
    let fields = match JsonParser::new(&input).parse_top_object() {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(io::stderr(), "invalid JSON input: {}", e);
            std::process::exit(2);
        }
    };
    let mut op = String::from("mask");
    let mut salt_hex: Option<String> = None;
    let mut text: Option<String> = None;
    let mut texts: Option<Vec<String>> = None;
    for (k, v) in fields {
        match (k.as_str(), v) {
            ("op", JsonVal::Str(s)) => op = s,
            ("salt_hex", JsonVal::Str(s)) => salt_hex = Some(s),
            ("text", JsonVal::Str(s)) => text = Some(s),
            ("texts", JsonVal::Arr(a)) => texts = Some(a),
            ("int_max_str_digits", JsonVal::Num(n)) => INT_MAX_STR_DIGITS.store(n, Ordering::Relaxed),
            _ => {}
        }
    }
    let salt = match salt_hex.as_deref().map(decode_hex) {
        Some(Ok(b)) => b,
        Some(Err(e)) => {
            let _ = writeln!(io::stderr(), "bad salt_hex: {}", e);
            std::process::exit(2);
        }
        None => {
            let _ = writeln!(io::stderr(), "missing salt_hex");
            std::process::exit(2);
        }
    };
    if op != "mask" && op != "scan" && op != "mask_batch" {
        let _ = writeln!(io::stderr(), "unknown op: {}", op);
        std::process::exit(2);
    }
    if op == "mask_batch" {
        let items = match texts {
            Some(a) => a,
            None => {
                let _ = writeln!(io::stderr(), "missing texts");
                std::process::exit(2);
            }
        };
        let mut out = String::from("[");
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 { out.push(','); }
            let (masked, hits) = masked_or_exit(&salt, item);
            out.push_str(&format!(
                "{{\"masked\":{},\"hits\":{}}}",
                json_escape(&masked),
                format_hits(&hits)
            ));
        }
        out.push(']');
        println!("{{\"rule_version\":{},\"results\":{}}}", json_escape(RULE_VERSION), out);
        return;
    }
    let text = match text {
        Some(t) => t,
        None => {
            let _ = writeln!(io::stderr(), "missing text");
            std::process::exit(2);
        }
    };
    let (masked, hits) = masked_or_exit(&salt, &text);
    let hits_json = format_hits(&hits);
    if op == "scan" {
        println!("{{\"rule_version\":{},\"hits\":{}}}", json_escape(RULE_VERSION), hits_json);
    } else {
        println!(
            "{{\"rule_version\":{},\"masked\":{},\"hits\":{}}}",
            json_escape(RULE_VERSION),
            json_escape(&masked),
            hits_json
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64url_encode(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | (b as u32) << (16 - 8 * i));
            for i in 0..chunk.len() + 1 {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }

    fn service_role_jwt(depth: usize) -> String {
        let payload = format!("{{\"role\":\"service_role\",\"x\":{}{}}}", "[".repeat(depth), "]".repeat(depth));
        format!("{}.{}.{}", b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#), b64url_encode(payload.as_bytes()),
                "sig".repeat(10))
    }

    #[test]
    fn the_top_level_object_takes_a_digit_limit() {
        let fields = JsonParser::new(r#"{"op": "scan", "int_max_str_digits": 10000}"#).parse_top_object().unwrap();
        assert!(matches!(fields[1], (ref k, JsonVal::Num(10000)) if k == "int_max_str_digits"));
        assert!(JsonParser::new(r#"{"int_max_str_digits": -1}"#).parse_top_object().is_err());
    }

    #[test]
    fn a_jwt_nested_deeper_than_it_reads_fails_the_scan() {
        // Not judged, and not left alone either: leaving it would send a service-role key unmasked
        // the payload object is one level, so MAX_DEPTH arrays inside it are read and one more is not
        let deepest_read = format!("key = {}", service_role_jwt(MAX_DEPTH));
        assert_eq!(find_spans(&deepest_read).unwrap().len(), 1);
        for depth in [MAX_DEPTH + 1, MAX_DEPTH * 10] {
            let text = format!("key = {}", service_role_jwt(depth));
            assert_eq!(find_spans(&text), Err(TooDeep), "depth {}", depth);
            assert!(mask_text(b"salt", &text).is_err());
        }
    }

    #[test]
    fn hmac_sha256_rfc4231_test_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn masks_all_supported_secret_types() {
        let salt = b"test-salt";
        let text = concat!(
            "a=\"sb_secret_PLANTEDinSOURCE0123456789\"\n",
            "b=\"sk-proj-abcdefghijklmnopqrstuvwxyz123456\"\n",
            "c=\"AIzaSyDummyKeyForTestingPurposes1234567\"\n",
            "d=\"ghp_abcdefghijklmnopqrstuvwxyz012345\"\n",
            "e=\"AKIAIOSFODNN7EXAMPLE\"\n",
            "t=\"sbp", "_0123456789abcdef", "0123456789abcdef01234567\"\n", // in parts: no token is written out
            "db=\"postgresql://postgres:hunter2-password@db.internal:5432/app\"\n",
            "STRIPE_API_KEY=\"rk_0123456789abcdef\"\n", // no live_ or test_: not a Stripe key (v6)
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
        );
        let (masked, hits) = mask_text(salt, text).unwrap();
        let kinds: Vec<&str> = hits.iter().map(|h| h.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "supabase_secret",
                "openai_key",
                "google_api_key",
                "github_token",
                "aws_access_key",
                "supabase_access_token",
                "connection_password",
                "assigned_secret",
                "private_key",
            ]
        );
        assert!(!masked.contains("PLANTEDinSOURCE"));
        assert!(!masked.contains("hunter2-password"));
        // Second scan finds nothing
        let (_, second) = mask_text(salt, &masked).unwrap();
        assert!(second.is_empty());
    }

    fn kinds(text: &str) -> Vec<(&'static str, String)> {
        find_spans(text).unwrap().into_iter().map(|(s, e, k)| (k, text[s..e].to_string())).collect()
    }

    #[test]
    fn private_key_blocks_are_found_whole_and_in_order() {
        let one = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----";
        let two = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        // two blocks with text between them, and two that touch
        assert_eq!(kinds(&format!("a\n{one}\nb\n{two}\nc")), vec![("private_key", one.to_string()), ("private_key", two.to_string())]);
        assert_eq!(kinds(&format!("{one}{two}")), vec![("private_key", one.to_string()), ("private_key", two.to_string())]);
        // the kinds named at BEGIN and END need not be the same: the block runs to the next "PRIVATE KEY-----" after an END
        let mixed = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----";
        assert_eq!(kinds(mixed), vec![("private_key", mixed.to_string())]);
    }

    #[test]
    fn a_header_that_is_never_completed_is_no_private_key_and_ends_the_search() {
        for text in ["-----BEGIN RSA PRIVATE KEY-----\nAAAA\n", "-----BEGIN something\n"] {
            assert!(kinds(&text.repeat(50)).iter().all(|(k, _)| *k != "private_key"), "{text}");
        }
        // an END that names no private key completes nothing on its own ...
        assert!(kinds("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END nothing\n").is_empty());
        // ... and the block does not run on to a later "PRIVATE KEY-----": the end line itself must be
        // "-----END … PRIVATE KEY-----", as the Python rule has it (v1 ran on to the next header)
        let run_on = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END nothing\n-----BEGIN RSA PRIVATE KEY-----";
        assert!(kinds(run_on).is_empty());
        // a complete block before the unfinished headers is still found; nothing after them can be one
        let one = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----";
        let text = format!("{one}\n-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN x\n");
        assert_eq!(kinds(&text), vec![("private_key", one.to_string())]);
    }

    #[test]
    fn unquoted_assignments_that_run_into_each_other_are_read_once() {
        // #171: every name reads the same value; it does not end the line, so nothing is found
        assert!(kinds(&("SECRET=".repeat(20000) + " x")).is_empty());
        // and where it does, the first name holds it all
        let text = "SECRET=".repeat(3) + "abcdefghijklmnop";
        assert_eq!(kinds(&text), vec![("assigned_secret_unquoted", "SECRET=SECRET=abcdefghijklmnop".to_string())]);
    }

    #[test]
    fn a_span_inside_one_already_found_is_not_found_again() {
        // the assignment's value lies inside the private key block: one hit, the block
        let text = "-----BEGIN RSA PRIVATE KEY-----\nAPI_KEY = \"abcdefghijklmnop1234\"\n-----END RSA PRIVATE KEY-----\nAPI_KEY = \"zyxwvutsrqponmlk9876\"";
        let found = kinds(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "private_key");
        assert_eq!(found[1], ("assigned_secret", "zyxwvutsrqponmlk9876".to_string()));
    }

    #[test]
    fn hits_carry_the_line_they_start_on() {
        let (_, hits) = mask_text(b"0123456789abcdef", "a\nb\nk = sb_secret_ABCDEFGHIJKLMNOPQRST\n\n\nk = sb_secret_ZYXWVUTSRQPONMLKJIHG\nsb_secret_AAAAAAAAAAAAAAAAAAAA sb_secret_BBBBBBBBBBBBBBBBBBBB").unwrap();
        assert_eq!(hits.iter().map(|h| h.line).collect::<Vec<_>>(), vec![3, 6, 7, 7]);
    }

    #[test]
    fn handles_multibyte_utf8_text_without_panicking() {
        let (masked, hits) = mask_text(b"salt", "正體中文測試 sb_secret_UTF8TEST0123456789 結尾").unwrap();
        assert_eq!(hits.len(), 1);
        assert!(masked.contains("正體中文測試 <SECRET:supabase_secret:fp="));
        assert!(masked.ends_with("> 結尾"));
    }

    #[test]
    fn malformed_surrogate_pair_returns_err_without_panicking() {
        let err = JsonParser::new(r#""\uD800\u0041""#).parse_string();
        assert!(err.is_err());
    }
}
