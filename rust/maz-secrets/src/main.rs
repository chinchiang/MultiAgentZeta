#![forbid(unsafe_code)]
//! Secret scanner and masker (TK-SEC-001..005, ADR-0003).
//!
//! Zero external crates, zero `unsafe`, no backtracking regular expressions. The scan was quadratic in the
//! number of hits and of unfinished private-key headers (measured, ADR-0003 revisions v1.4.96 and v1.4.103);
//! the three causes are gone and the measured time now grows with the size of the input. That is a
//! measurement on the shapes tried, not a proof for every input; the caller's timeout still bounds a scan.
//! Protocol (stdin -> stdout, single JSON object):
//!   Input:  {"op": "scan" | "mask", "salt_hex": "<hex>", "text": "<string>"}
//!   Output: {"rule_version": "maz-secrets-rules-v1", "masked": "<string>", "hits": [...]}

use std::io::{self, Read, Write};

// Its own name, not the Python scanner's: the two rule sets differ (#109), and a report must say which one ran.
const RULE_VERSION: &str = "maz-secrets-rules-v1";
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

fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_placeholder(s: &str) -> bool {
    if !s.starts_with("<SECRET:") || !s.ends_with('>') {
        return false;
    }
    if let Some(pos) = s.find(":fp=") {
        let kind = &s[8..pos];
        let fp = &s[pos + 4..s.len() - 1];
        !kind.is_empty()
            && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && fp.len() == 16
            && fp.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    } else {
        false
    }
}

fn is_service_role_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let _hdr = match parts.next() { Some(p) => p, None => return false };
    let payload_b64 = match parts.next() { Some(p) => p, None => return false };
    let payload_bytes = match decode_base64url(payload_b64) { Some(b) => b, None => return false };
    let payload = match std::str::from_utf8(&payload_bytes) { Ok(s) => s, Err(_) => return false };
    // Check `"role"` followed by optional whitespace, `:`, optional whitespace, `"service_role"`
    let bytes = payload.as_bytes();
    let needle = b"\"role\"";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
                if payload[j..].starts_with("\"service_role\"") {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    start: usize,
    end: usize,
    kind: &'static str,
    line: usize,
    fp: String,
}

/// The spans found so far. None of them overlaps another, so whether a new span overlaps one is settled by the
/// span that starts last before the new one ends: looking at every span for every hit made the scan quadratic in
/// the number of hits (#142).
struct Spans {
    by_start: std::collections::BTreeMap<usize, (usize, &'static str)>,
}

impl Spans {
    fn new() -> Self {
        Self { by_start: std::collections::BTreeMap::new() }
    }

    fn overlaps(&self, start: usize, end: usize) -> bool {
        self.by_start.range(..end).next_back().is_some_and(|(_, &(e, _))| start < e)
    }

    fn push(&mut self, (start, end, kind): (usize, usize, &'static str)) {
        self.by_start.insert(start, (end, kind));
    }

    /// In the order of their start.
    fn into_sorted(self) -> Vec<(usize, usize, &'static str)> {
        self.by_start.into_iter().map(|(s, (e, k))| (s, e, k)).collect()
    }
}

fn overlaps(found: &Spans, start: usize, end: usize) -> bool {
    found.overlaps(start, end)
}

/// For a JWT that may start at `start` (an "eyJ"): the end of its first part, the end of the token, and whether
/// everything after the first part holds: ".eyJ", a second part of at least 5 token characters, ".", a third of
/// at least 10, and a payload that names the service role. The payload is the second part, so the answer is the
/// same for every start whose first part ends at the same place.
fn jwt_rest(text: &str, start: usize) -> (usize, usize, bool) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut p1 = start + 3;
    while p1 < n && is_token_char(bytes[p1]) { p1 += 1; }
    if !(p1 < n && bytes[p1] == b'.' && bytes[p1 + 1..].starts_with(b"eyJ")) {
        return (p1, p1, false);
    }
    let mut p2 = p1 + 4;
    while p2 < n && is_token_char(bytes[p2]) { p2 += 1; }
    if !(p2 - (p1 + 4) >= 5 && p2 < n && bytes[p2] == b'.') {
        return (p1, p2, false);
    }
    let mut p3 = p2 + 1;
    while p3 < n && is_token_char(bytes[p3]) { p3 += 1; }
    (p1, p3, p3 - (p2 + 1) >= 10 && is_service_role_jwt(&text[start..p3]))
}

fn find_spans(text: &str) -> Vec<(usize, usize, &'static str)> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut found = Spans::new();

    // 1. Private key blocks: from a BEGIN, the next "PRIVATE KEY-----", the next "-----END " after it and the
    // next "PRIVATE KEY-----" after that. Each of the three is looked for to the end of the text, and when one
    // is not there it is not there for any later BEGIN either: a later BEGIN looks in a part of the same text.
    // So the first BEGIN that cannot be completed ends the search; trying each later one made it quadratic (#142).
    let mut i = 0;
    while let Some(rel) = text[i..].find("-----BEGIN ") {
        let start = i + rel;
        let Some(hdr_end_rel) = text[start..].find("PRIVATE KEY-----") else { break };
        let after_hdr = start + hdr_end_rel + "PRIVATE KEY-----".len();
        let Some(end_rel) = text[after_hdr..].find("-----END ") else { break };
        let end_start = after_hdr + end_rel;
        let Some(tail_rel) = text[end_start..].find("PRIVATE KEY-----") else { break };
        let end = end_start + tail_rel + "PRIVATE KEY-----".len();
        if !overlaps(&found, start, end) {
            found.push((start, end, "private_key"));
        }
        i = end;
    }

    // 2. Prefix-based linear scans: sb_secret_, sk-, AIza, gh[pousr]_, AKIA, eyJ (JWT)
    // A JWT's first part runs to the end of the stretch of token characters it starts in, the same end for every
    // "eyJ" in that stretch, and what follows that end (the other two parts, and whether the payload names the
    // service role) is the same for all of them. It is worked out once per stretch and kept here as (end of the
    // first part, end of the token, whether the rest holds); looking at it again for every "eyJ" made a stretch of
    // them take a time that grows with the square of its length. Only the length of the first part and the overlap
    // with what was found already depend on where the token starts, and are checked for each.
    let mut jwt_stretch: Option<(usize, usize, bool)> = None;
    let mut idx = 0;
    while idx < n {
        if bytes[idx..].starts_with(b"sb_secret_") {
            let mut end = idx + 10;
            while end < n && is_token_char(bytes[end]) { end += 1; }
            if end - (idx + 10) >= 16 && !overlaps(&found, idx, end) {
                found.push((idx, end, "supabase_secret"));
                idx = end;
                continue;
            }
        }
        let at_wb = idx == 0 || !is_word(bytes[idx - 1]);
        if at_wb && bytes[idx..].starts_with(b"sk-") {
            let mut body_start = idx + 3;
            if bytes[body_start..].starts_with(b"proj-") {
                body_start += 5;
            } else if bytes[body_start..].starts_with(b"svcacct-") {
                body_start += 8;
            }
            let mut end = body_start;
            while end < n && is_token_char(bytes[end]) { end += 1; }
            if end - body_start >= 20 && !overlaps(&found, idx, end) {
                found.push((idx, end, "openai_key"));
                idx = end;
                continue;
            }
        }
        if at_wb && bytes[idx..].starts_with(b"AIza") && idx + 39 <= n {
            let cand = &bytes[idx + 4..idx + 39];
            let end_wb = idx + 39 == n || !is_word(bytes[idx + 39]);
            if end_wb && cand.iter().all(|&b| is_token_char(b)) && !overlaps(&found, idx, idx + 39) {
                found.push((idx, idx + 39, "google_api_key"));
                idx += 39;
                continue;
            }
        }
        if at_wb && idx + 4 < n && bytes[idx] == b'g' && bytes[idx + 1] == b'h'
            && matches!(bytes[idx + 2], b'p' | b'o' | b'u' | b's' | b'r') && bytes[idx + 3] == b'_'
        {
            let mut end = idx + 4;
            while end < n && bytes[end].is_ascii_alphanumeric() { end += 1; }
            if end - (idx + 4) >= 20 && !overlaps(&found, idx, end) {
                found.push((idx, end, "github_token"));
                idx = end;
                continue;
            }
        }
        if at_wb && bytes[idx..].starts_with(b"AKIA") && idx + 20 <= n {
            let cand = &bytes[idx + 4..idx + 20];
            let end_wb = idx + 20 == n || !is_word(bytes[idx + 20]);
            if end_wb && cand.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && !overlaps(&found, idx, idx + 20)
            {
                found.push((idx, idx + 20, "aws_access_key"));
                idx += 20;
                continue;
            }
        }
        if bytes[idx..].starts_with(b"eyJ") {
            let (p1, p3, rest) = match jwt_stretch {
                Some(stretch) if idx < stretch.0 => stretch,
                _ => {
                    let stretch = jwt_rest(text, idx);
                    jwt_stretch = Some(stretch);
                    stretch
                }
            };
            if p1 - (idx + 3) >= 5 && rest && !overlaps(&found, idx, p3) {
                found.push((idx, p3, "supabase_service_role_jwt"));
                idx = p3;
                continue;
            }
        }
        idx += 1;
    }

    // 3. Connection string password: scheme://user:PASS@
    let mut pos = 0;
    while let Some(rel) = text[pos..].find("://") {
        let sep = pos + rel;
        let mut s = sep;
        while s > 0 && (bytes[s - 1].is_ascii_alphanumeric() || matches!(bytes[s - 1], b'+' | b'.' | b'-')) {
            s -= 1;
        }
        if s < sep && bytes[s].is_ascii_alphabetic() {
            let u_start = sep + 3;
            let mut p = u_start;
            while p < n && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b':' | b'/' | b'@' | b'\'' | b'"') {
                p += 1;
            }
            if p > u_start && p < n && bytes[p] == b':' {
                let pass_start = p + 1;
                let mut pass_end = pass_start;
                while pass_end < n && !bytes[pass_end].is_ascii_whitespace() && !matches!(bytes[pass_end], b'@' | b'/' | b'\'' | b'"') {
                    pass_end += 1;
                }
                if pass_end - pass_start >= 4 && pass_end < n && bytes[pass_end] == b'@'
                    && !is_placeholder(&text[pass_start..pass_end])
                    && !overlaps(&found, pass_start, pass_end)
                {
                    found.push((pass_start, pass_end, "connection_password"));
                }
            }
        }
        pos = sep + 3;
    }

    // 4. Assigned secret: *SECRET*|*PASSWORD*|*PASSWD*|*PRIVATE_KEY*|*ACCESS_TOKEN*|*API_KEY*|*SERVICE_ROLE_KEY* = "..."
    let keywords = ["SECRET", "PASSWORD", "PASSWD", "PRIVATE_KEY", "ACCESS_TOKEN", "API_KEY", "SERVICE_ROLE_KEY"];
    let mut k = 0;
    while k < n {
        if is_word(bytes[k]) {
            let w_start = k;
            while k < n && is_word(bytes[k]) { k += 1; }
            let word = &text[w_start..k];
            let upper = word.to_ascii_uppercase();
            if keywords.iter().any(|kw| upper.contains(kw)) {
                let mut j = k;
                while j < n && bytes[j].is_ascii_whitespace() { j += 1; }
                if j < n && (bytes[j] == b'=' || bytes[j] == b':') {
                    j += 1;
                    while j < n && bytes[j].is_ascii_whitespace() { j += 1; }
                    if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                        let q = bytes[j];
                        let v_start = j + 1;
                        let mut v_end = v_start;
                        while v_end < n && bytes[v_end] != q && !bytes[v_end].is_ascii_whitespace()
                            && !matches!(bytes[v_end], b'<' | b'>')
                        {
                            v_end += 1;
                        }
                        if v_end < n && bytes[v_end] == q && v_end - v_start >= 12
                            && !is_placeholder(&text[v_start..v_end])
                            && !overlaps(&found, v_start, v_end)
                        {
                            found.push((v_start, v_end, "assigned_secret"));
                        }
                    }
                }
            }
        } else {
            k += 1;
        }
    }

    found.into_sorted()
}

fn mask_text(salt: &[u8], text: &str) -> (String, Vec<Hit>) {
    let spans = find_spans(text);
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
    (out, hits)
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
            let (masked, hits) = mask_text(&salt, item);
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
    let (masked, hits) = mask_text(&salt, &text);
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
            "db=\"postgresql://postgres:hunter2-password@db.internal:5432/app\"\n",
            "STRIPE_API_KEY=\"rk_live_0123456789abcdef\"\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
        );
        let (masked, hits) = mask_text(salt, text);
        let kinds: Vec<&str> = hits.iter().map(|h| h.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "supabase_secret",
                "openai_key",
                "google_api_key",
                "github_token",
                "aws_access_key",
                "connection_password",
                "assigned_secret",
                "private_key",
            ]
        );
        assert!(!masked.contains("PLANTEDinSOURCE"));
        assert!(!masked.contains("hunter2-password"));
        // Second scan finds nothing
        let (_, second) = mask_text(salt, &masked);
        assert!(second.is_empty());
    }

    fn kinds(text: &str) -> Vec<(&'static str, String)> {
        find_spans(text).into_iter().map(|(s, e, k)| (k, text[s..e].to_string())).collect()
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
        // ... but the block runs on to the next "PRIVATE KEY-----", here the header of the block that follows
        let run_on = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END nothing\n-----BEGIN RSA PRIVATE KEY-----";
        assert_eq!(kinds(run_on), vec![("private_key", run_on.to_string())]);
        // a complete block before the unfinished headers is still found; nothing after them can be one
        let one = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----";
        let text = format!("{one}\n-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN x\n");
        assert_eq!(kinds(&text), vec![("private_key", one.to_string())]);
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
        let (_, hits) = mask_text(b"0123456789abcdef", "a\nb\nk = sb_secret_ABCDEFGHIJKLMNOPQRST\n\n\nk = sb_secret_ZYXWVUTSRQPONMLKJIHG\nsb_secret_AAAAAAAAAAAAAAAAAAAA sb_secret_BBBBBBBBBBBBBBBBBBBB");
        assert_eq!(hits.iter().map(|h| h.line).collect::<Vec<_>>(), vec![3, 6, 7, 7]);
    }

    #[test]
    fn handles_multibyte_utf8_text_without_panicking() {
        let (masked, hits) = mask_text(b"salt", "正體中文測試 sb_secret_UTF8TEST0123456789 結尾");
        assert_eq!(hits.len(), 1);
        assert!(masked.contains("正體中文測試 <SECRET:supabase_secret:fp="));
        assert!(masked.ends_with("> 結尾"));
    }
}
