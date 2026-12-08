#![forbid(unsafe_code)]
//! Deterministic SQL RLS fact extractor for `supabase/migrations/*.sql` (TK-ARC-004, TK-DAT-007, ADR-0003).
//!
//! Zero external crates, zero `unsafe`. A port of `toolkit/extract.py`, function for function: the same
//! statements, the same masking, the same order of readings (`do`, function, drop/alter, create table, create
//! policy, alter table) and the same reasons. Text is handled as characters, never as bytes, so no input makes
//! it panic. The differential test in toolkit/tests/test_rust_components.py holds the two to the same output on
//! a fixed corpus and on seeded random SQL; it proves agreement on those inputs, not on all.
//!
//! Known limit: word and space classes follow Rust's Unicode tables, Python's follow its own. They agree on
//! ASCII, CJK and the common scripts; a combining mark next to a keyword may be read differently.
//!
//! Not on the runtime path: a run inventories with the Python extractor (CODING_STANDARDS rule 16).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

const RULE: &str = "sql-rls-v2";
const SUPPORTED_VERSION: &str = "postgresql-17";
const NO_SCHEMA: &str = "table name has no schema";
const UNTRACKED: &str = "statement changes a table or policy that is not tracked";
const NOT_UNDERSTOOD: &str = "policy statement not understood";

// --- character classes: PostgreSQL's lexer, as toolkit/extract.py has them (〈定義：擷取結果〉 字元類別) -----------
// No Unicode table: whitespace is ASCII, and every character beyond ASCII is an identifier character. The two
// extractors agree whatever Unicode version Rust or Python ships with.

/// Whitespace as PostgreSQL reads it: space, tab, newline, carriage return, form feed, vertical tab.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{c}' | '\u{b}')
}

/// A character of an identifier as PostgreSQL reads one: an ASCII letter or digit, '_', '$', or any character
/// beyond ASCII. A keyword ends, and starts, where the characters next to it are none of these.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || !c.is_ascii()
}

/// Keywords are matched with ASCII letters in either case and nothing else.
fn folded(c: char) -> char {
    c.to_ascii_lowercase()
}

fn trim(t: &[char]) -> &[char] {
    let mut a = 0;
    let mut b = t.len();
    while a < b && is_space(t[a]) { a += 1; }
    while b > a && is_space(t[b - 1]) { b -= 1; }
    &t[a..b]
}

fn text_of(t: &[char]) -> String {
    t.iter().collect()
}

// --- the pieces the regular expressions of extract.py are made of ----------------------------------------------

/// A literal keyword at `i`, ignoring case. Returns the position after it.
fn lit(t: &[char], i: usize, word: &str) -> Option<usize> {
    let mut j = i;
    for w in word.chars() {
        if j >= t.len() || folded(t[j]) != w { return None; }
        j += 1;
    }
    Some(j)
}

/// `\b` at `i`.
fn boundary(t: &[char], i: usize) -> bool {
    let before = i > 0 && is_word(t[i - 1]);
    let after = i < t.len() && is_word(t[i]);
    before != after
}

/// `\s+` at `i`: the position after the white space, None when there is none.
fn spaces(t: &[char], i: usize) -> Option<usize> {
    let j = skip_spaces(t, i);
    if j > i { Some(j) } else { None }
}

/// `\s*` at `i`.
fn skip_spaces(t: &[char], mut i: usize) -> usize {
    while i < t.len() && is_space(t[i]) { i += 1; }
    i
}

/// Keywords separated by `\s+`, the first at `i`. Returns the position after the last.
fn words(t: &[char], i: usize, list: &[&str]) -> Option<usize> {
    let mut j = lit(t, i, list[0])?;
    for w in &list[1..] {
        j = spaces(t, j)?;
        j = lit(t, j, w)?;
    }
    Some(j)
}

/// A character an unquoted identifier may start with, besides '_': an ASCII letter or any character beyond ASCII.
/// The same with and without IGNORECASE, which no longer reaches beyond ASCII.
fn letter(c: char, _ignore_case: bool) -> bool {
    c.is_ascii_alphabetic() || !c.is_ascii()
}

/// `_IDENT` as the case-sensitive patterns read it.
fn ident(t: &[char], i: usize) -> Option<usize> {
    ident_as(t, i, false)
}

/// `_IDENT` as the patterns compiled with re.IGNORECASE read it.
fn ident_ci(t: &[char], i: usize) -> Option<usize> {
    ident_as(t, i, true)
}

/// `_IDENT`: a quoted identifier (a doubled quote inside is a quote) or an unquoted one: a letter, '_' or a
/// character beyond ASCII, then any of those, digits and '$'.
fn ident_as(t: &[char], i: usize, ignore_case: bool) -> Option<usize> {
    if i >= t.len() { return None; }
    if t[i] == '"' {
        let mut j = i + 1;
        let mut inner = 0usize;
        while j < t.len() {
            if t[j] == '"' {
                if j + 1 < t.len() && t[j + 1] == '"' { j += 2; inner += 1; continue; }
                return if inner > 0 { Some(j + 1) } else { None };
            }
            j += 1;
            inner += 1;
        }
        return None;
    }
    if letter(t[i], ignore_case) || t[i] == '_' {
        let mut j = i + 1;
        while j < t.len() && (letter(t[j], ignore_case) || t[j].is_ascii_digit() || t[j] == '_' || t[j] == '$') {
            j += 1;
        }
        return Some(j);
    }
    None
}

/// `_IDENT(?:\s*\.\s*_IDENT)?` at `i` in a pattern compiled with re.IGNORECASE, the longer reading first as
/// the regular expression takes it.
fn maybe_qualified(t: &[char], i: usize) -> Option<usize> {
    let first = ident_ci(t, i)?;
    let dot = skip_spaces(t, first);
    if dot < t.len() && t[dot] == '.' {
        if let Some(second) = ident_ci(t, skip_spaces(t, dot + 1)) { return Some(second); }
    }
    Some(first)
}

fn unquote(id: &[char]) -> String {
    if id.first() == Some(&'"') {
        text_of(&id[1..id.len() - 1]).replace("\"\"", "\"")
    } else {
        text_of(id).to_ascii_lowercase()  // PostgreSQL folds the ASCII letters of an unquoted name only
    }
}

/// `_qualified`: "schema.table" when the whole of `name` (stripped) is two identifiers around a dot.
fn qualified(name: &[char]) -> Option<String> {
    let name = trim(name);
    let first = ident(name, 0)?;
    let dot = skip_spaces(name, first);
    if dot >= name.len() || name[dot] != '.' { return None; }
    let start = skip_spaces(name, dot + 1);
    let second = ident(name, start)?;
    if second != name.len() { return None; }
    Some(format!("{}.{}", unquote(&name[..first]), unquote(&name[start..second])))
}

// --- quoted text and statements -----------------------------------------------------------------------------------

fn is_e_quote(t: &[char], i: usize) -> bool {
    t[i] == '\'' && i > 0 && matches!(t[i - 1], 'e' | 'E')
        && !(i > 1 && is_word(t[i - 2]))
}

enum Quoted {
    No,
    Open,
    To(usize),
}

/// `_quoted_end`: where the '...' / E'...' / "..." / $tag$...$tag$ literal starting at `i` ends.
fn quoted_end(t: &[char], i: usize) -> Quoted {
    let c = t[i];
    if c == '\'' || c == '"' {
        let escapes = is_e_quote(t, i);
        let mut end = i + 1;
        while end < t.len() {
            if escapes && t[end] == '\\' {
                end += 2;
            } else if t[end] == c && end + 1 < t.len() && t[end + 1] == c {
                end += 2;
            } else if t[end] == c {
                return Quoted::To(end + 1);
            } else {
                end += 1;
            }
        }
        return Quoted::Open;
    }
    if c == '$' && !(i > 0 && is_word(t[i - 1])) {
        let mut j = i + 1;
        if j < t.len() && (t[j].is_ascii_alphabetic() || t[j] == '_' || !t[j].is_ascii()) {
            j += 1;
            while j < t.len() && (t[j].is_ascii_alphanumeric() || t[j] == '_' || !t[j].is_ascii()) { j += 1; }
        }
        if j < t.len() && t[j] == '$' {
            let tag = &t[i..=j];
            let mut k = j + 1;
            while k + tag.len() <= t.len() {
                if &t[k..k + tag.len()] == tag { return Quoted::To(k + tag.len()); }
                k += 1;
            }
            return Quoted::Open;
        }
    }
    Quoted::No
}

fn starts(t: &[char], i: usize, a: char, b: char) -> bool {
    i + 1 < t.len() && t[i] == a && t[i + 1] == b
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Statement {
    line: usize,
    text: Vec<char>,
}

/// `_statements`: the statements of one file with the line of their first token, comments left out, and the
/// line where a string, comment or $-quote is never closed.
fn split_statements(t: &[char]) -> (Vec<Statement>, Option<usize>) {
    let mut out = Vec::new();
    let mut buf: Vec<char> = Vec::new();
    let mut line: usize = 1;
    let mut start: Option<usize> = None;
    let mut i = 0;
    while i < t.len() {
        if starts(t, i, '-', '-') {
            while i < t.len() && t[i] != '\n' { i += 1; }
            continue;
        }
        if starts(t, i, '/', '*') {
            let mut depth = 1usize;
            let mut end = i + 2;
            while end < t.len() && depth > 0 {
                if starts(t, end, '/', '*') { depth += 1; end += 2; }
                else if starts(t, end, '*', '/') { depth -= 1; end += 2; }
                else { end += 1; }
            }
            if depth > 0 { return (out, Some(line)); }
            if start.is_some() { buf.push(' '); }
            line += t[i..end].iter().filter(|&&c| c == '\n').count();
            i = end;
            continue;
        }
        let end = match quoted_end(t, i) {
            Quoted::Open => return (out, Some(line)),
            Quoted::To(end) => end,
            Quoted::No => {
                if t[i] == ';' {
                    if let Some(first) = start {
                        out.push(Statement { line: first, text: trim(&buf).to_vec() });
                    }
                    buf.clear();
                    start = None;
                    i += 1;
                    continue;
                }
                i + 1
            }
        };
        let seg = &t[i..end];
        if start.is_none() && !seg.iter().all(|&c| is_space(c)) { start = Some(line); }
        if start.is_some() { buf.extend_from_slice(seg); }
        line += seg.iter().filter(|&&c| c == '\n').count();
        i = end;
    }
    if let Some(first) = start {
        let rest = trim(&buf);
        if !rest.is_empty() { out.push(Statement { line: first, text: rest.to_vec() }); }
    }
    (out, None)
}

/// `_masked`: the text with quoted parts and everything inside parentheses blanked, each character keeping its
/// place, and whether the parentheses balance.
fn masked(t: &[char]) -> (Vec<char>, bool) {
    let mut out: Vec<char> = Vec::with_capacity(t.len());
    let mut depth: isize = 0;
    let mut lowest: isize = 0;
    let mut i = 0;
    while i < t.len() {
        match quoted_end(t, i) {
            Quoted::Open => {
                out.extend(std::iter::repeat('~').take(t.len() - i));
                return (out, false);
            }
            Quoted::To(end) => {
                if is_e_quote(t, i) && depth == 0 {
                    if let Some(last) = out.last_mut() { *last = '~'; }
                }
                let fill = if depth == 0 { '~' } else { ' ' };
                out.extend(std::iter::repeat(fill).take(end - i));
                i = end;
                continue;
            }
            Quoted::No => {}
        }
        let c = t[i];
        if c == '(' {
            out.push(if depth == 0 { '(' } else { ' ' });
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            lowest = lowest.min(depth);
            out.push(if depth == 0 { ')' } else { ' ' });
        } else {
            out.push(if depth == 0 { c } else { ' ' });
        }
        i += 1;
    }
    (out, depth == 0 && lowest == 0)
}

/// `_split_top_commas`: the (start, end) of the slices between the commas still present in `mask`.
fn top_comma_slices(mask: &[char]) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, &c) in mask.iter().enumerate() {
        if c == ',' {
            parts.push((start, i));
            start = i + 1;
        }
    }
    parts.push((start, mask.len()));
    parts
}

// --- readings of one statement (`_read`) ---------------------------------------------------------------------------

enum Fact {
    Table(String),
    Rls(String, bool),
    Policy { name: String, table: String, permissive: bool, command: String, roles: Vec<String>,
             using: Option<String>, with_check: Option<String> },
}

/// `row\s+level\s+security` at `i`.
fn rls_words(t: &[char], i: usize) -> Option<usize> {
    words(t, i, &["row", "level", "security"])
}

/// `_FUNCTION.match`: create [or replace] function|procedure, then a word boundary.
fn is_function(t: &[char]) -> bool {
    let Some(p) = lit(t, 0, "create").and_then(|p| spaces(t, p)) else { return false };
    let after = |p: usize| {
        [lit(t, p, "function"), lit(t, p, "procedure")].into_iter().flatten().any(|e| boundary(t, e))
    };
    if let Some(q) = words(t, p, &["or", "replace"]).and_then(|q| spaces(t, q)) {
        if after(q) { return true; }
    }
    after(p)
}

/// `_MAY_CHANGE.search`: create table, create policy or row level security anywhere in the statement.
fn may_change(t: &[char]) -> bool {
    (0..t.len()).any(|i| {
        words(t, i, &["create", "table"]).is_some() || words(t, i, &["create", "policy"]).is_some()
            || rls_words(t, i).is_some()
    })
}

/// `_DROPS_OR_ALTERS.match`.
fn drops_or_alters(t: &[char]) -> bool {
    let kind = |p: usize, kinds: &[&str]| kinds.iter().any(|k| lit(t, p, k).is_some_and(|e| boundary(t, e)));
    if let Some(p) = lit(t, 0, "drop").and_then(|p| spaces(t, p)) {
        if kind(p, &["table", "policy", "schema"]) { return true; }
    }
    if let Some(p) = lit(t, 0, "alter").and_then(|p| spaces(t, p)) {
        if kind(p, &["policy", "schema"]) { return true; }
    }
    false
}

/// `_CREATE_TABLE.match`: the (start, end) of the table name.
fn create_table(t: &[char]) -> Option<(usize, usize)> {
    let c = lit(t, 0, "create").and_then(|p| spaces(t, p))?;
    let mut heads = Vec::new();
    if let Some(u) = lit(t, c, "unlogged").and_then(|p| spaces(t, p)) { heads.push(u); }
    heads.push(c);
    for h in heads {
        let Some(tbl) = lit(t, h, "table").and_then(|p| spaces(t, p)) else { continue };
        if let Some(n) = words(t, tbl, &["if", "not", "exists"]).and_then(|p| spaces(t, p)) {
            if let Some(end) = maybe_qualified(t, n) { return Some((n, end)); }
        }
        if let Some(end) = maybe_qualified(t, tbl) { return Some((tbl, end)); }
    }
    None
}

/// The tail of `_POLICY_TAIL` after the roles: `(?:using\s*(\(\s*\))\s*)?(?:with\s+check\s*(\(\s*\))\s*)?$`.
/// Returns the (start, end) of the two parenthesised conditions when the tail matches to the end.
#[allow(clippy::type_complexity)]
fn policy_conditions(m: &[char], i: usize) -> Option<(Option<(usize, usize)>, Option<(usize, usize)>)> {
    let paren = |p: usize| -> Option<(usize, usize)> {
        if p < m.len() && m[p] == '(' {
            let close = skip_spaces(m, p + 1);
            if close < m.len() && m[close] == ')' { return Some((p, close + 1)); }
        }
        None
    };
    let mut p = i;
    let mut using = None;
    if let Some(u) = lit(m, p, "using") {
        if let Some(span) = paren(skip_spaces(m, u)) {
            using = Some(span);
            p = skip_spaces(m, span.1);
        }
    }
    let mut check = None;
    if let Some(w) = words(m, p, &["with", "check"]) {
        if let Some(span) = paren(skip_spaces(m, w)) {
            check = Some(span);
            p = skip_spaces(m, span.1);
        }
    }
    if p == m.len() { Some((using, check)) } else { None }
}

/// `_policy`: the policy of a create policy statement whose name and table end at `after`.
fn policy(t: &[char], name: &[char], table: String, after: usize) -> Option<Fact> {
    let rest = &t[after..];
    let (m, balanced) = masked(rest);
    if !balanced { return None; }
    let mut p = skip_spaces(&m, 0);
    let mut permissive = true;
    if let Some(a) = lit(&m, p, "as").and_then(|a| spaces(&m, a)) {
        for (word, value) in [("permissive", true), ("restrictive", false)] {
            if let Some(e) = lit(&m, a, word) {
                if boundary(&m, e) {
                    permissive = value;
                    p = skip_spaces(&m, e);
                }
            }
        }
    }
    let mut command = "all";
    if let Some(f) = lit(&m, p, "for").and_then(|f| spaces(&m, f)) {
        for word in ["all", "select", "insert", "update", "delete"] {
            if let Some(e) = lit(&m, f, word) {
                if boundary(&m, e) {
                    command = word;
                    p = skip_spaces(&m, e);
                    break;
                }
            }
        }
    }
    // `(?:to\s+(.+?)\s*)?`: the shortest role list after which the conditions match to the end
    let mut roles_span = None;
    let mut conditions = None;
    if let Some(start) = lit(&m, p, "to").and_then(|q| spaces(&m, q)) {
        'lazy: for end in start + 1..=m.len() {
            let mut q = end;
            loop {
                if let Some(found) = policy_conditions(&m, q) {
                    roles_span = Some((start, end));
                    conditions = Some(found);
                    break 'lazy;
                }
                if q < m.len() && is_space(m[q]) { q += 1; } else { break; }
            }
        }
    }
    if conditions.is_none() {
        conditions = policy_conditions(&m, p);
    }
    let (using, check) = conditions?;
    let roles = match roles_span {
        Some((start, end)) => {
            let mut found = Vec::new();
            for (a, b) in top_comma_slices(&m[start..end]) {
                let role = trim(&rest[start + a..start + b]);
                if ident(role, 0) != Some(role.len()) || role.is_empty() { return None; }
                found.push(unquote(role));
            }
            found
        }
        None => vec!["public".to_string()],
    };
    let inside = |span: Option<(usize, usize)>| span.map(|(a, b)| text_of(trim(&rest[a + 1..b - 1])));
    let name = if name.first() == Some(&'"') {
        text_of(&name[1..name.len() - 1]).replace("\"\"", "\"")
    } else {
        text_of(name).to_ascii_lowercase()
    };
    Some(Fact::Policy { name, table, permissive, command: command.to_string(), roles,
                        using: inside(using), with_check: inside(check) })
}

/// `_alter_table` on the table name and the rest of an ALTER TABLE statement.
fn alter_table(name: &[char], body: &[char]) -> (Vec<Fact>, Option<&'static str>) {
    let body = trim(body);
    let (m, balanced) = masked(body);
    if !balanced { return (Vec::new(), Some(UNTRACKED)); }
    let mut states = Vec::new();
    let actions: Vec<&[char]> = top_comma_slices(&m).into_iter().map(|(a, b)| trim(&m[a..b])).collect();
    if actions.iter().any(|a| a.is_empty()) { return (Vec::new(), Some(UNTRACKED)); }
    for action in actions {
        let whole = |word: &str| lit(action, 0, word).and_then(|p| spaces(action, p))
            .and_then(|p| rls_words(action, p)) == Some(action.len());
        if whole("enable") {
            states.push(true);
        } else if whole("disable") {
            states.push(false);
        } else {
            let force = |p: usize| lit(action, p, "force").and_then(|q| spaces(action, q))
                .and_then(|q| rls_words(action, q)).is_some();
            let untracked = force(0)
                || lit(action, 0, "no").and_then(|p| spaces(action, p)).is_some_and(force)
                || lit(action, 0, "rename").is_some_and(|e| boundary(action, e))
                || words(action, 0, &["set", "schema"]).is_some_and(|e| boundary(action, e))
                || (0..action.len()).any(|i| boundary(action, i)
                    && rls_words(action, i).is_some_and(|e| boundary(action, e)));
            if untracked { return (Vec::new(), Some(UNTRACKED)); }
        }
    }
    if states.is_empty() { return (Vec::new(), None); }
    match qualified(name) {
        Some(table) => (states.into_iter().map(|on| Fact::Rls(table.clone(), on)).collect(), None),
        None => (Vec::new(), Some(NO_SCHEMA)),
    }
}

/// `_ALTER_TABLE.match`: the table name and the rest, trying the optional parts as the regular expression does
/// (present first, then absent).
fn alter_table_parts(t: &[char]) -> Option<(usize, usize, usize)> {
    let head = words(t, 0, &["alter", "table"]).and_then(|p| spaces(t, p))?;
    let mut after_if = Vec::new();
    if let Some(p) = words(t, head, &["if", "exists"]).and_then(|p| spaces(t, p)) { after_if.push(p); }
    after_if.push(head);
    for a in after_if {
        let mut after_only = Vec::new();
        if let Some(p) = lit(t, a, "only").and_then(|p| spaces(t, p)) { after_only.push(p); }
        after_only.push(a);
        for n in after_only {
            let Some(first) = ident_ci(t, n) else { continue };
            let mut ends = Vec::new();
            let dot = skip_spaces(t, first);
            if dot < t.len() && t[dot] == '.' {
                if let Some(second) = ident_ci(t, skip_spaces(t, dot + 1)) { ends.push(second); }
            }
            ends.push(first);
            for end in ends {
                let star = skip_spaces(t, end);
                if star < t.len() && t[star] == '*' {
                    if let Some(body) = spaces(t, star + 1) { return Some((n, end, body)); }
                }
                if let Some(body) = spaces(t, end) { return Some((n, end, body)); }
            }
        }
    }
    None
}

/// `_read`: the facts of one statement and the reason it is unresolved, if it is.
fn read(t: &[char]) -> (Vec<Fact>, Option<&'static str>) {
    if lit(t, 0, "do").is_some_and(|e| boundary(t, e)) {
        return (Vec::new(), Some("do block runs SQL that is not read"));
    }
    if is_function(t) {
        let reason = "function or procedure body may change tables or policies and is not read";
        return (Vec::new(), if may_change(t) { Some(reason) } else { None });
    }
    if drops_or_alters(t) { return (Vec::new(), Some(UNTRACKED)); }
    if let Some((a, b)) = create_table(t) {
        return match qualified(&t[a..b]) {
            Some(table) => (vec![Fact::Table(table)], None),
            None => (Vec::new(), Some(NO_SCHEMA)),
        };
    }
    if words(t, 0, &["create", "policy"]).is_some_and(|e| boundary(t, e)) {
        // `_CREATE_POLICY.match`: create policy NAME on TABLE
        let parts = words(t, 0, &["create", "policy"]).and_then(|p| spaces(t, p)).and_then(|n| {
            let name_end = ident_ci(t, n)?;
            let on = spaces(t, name_end).and_then(|p| lit(t, p, "on")).and_then(|p| spaces(t, p))?;
            let table_end = maybe_qualified(t, on)?;
            Some((n, name_end, on, table_end))
        });
        let Some((n, name_end, on, table_end)) = parts else { return (Vec::new(), Some(NOT_UNDERSTOOD)) };
        let Some(table) = qualified(&t[on..table_end]) else { return (Vec::new(), Some(NO_SCHEMA)) };
        return match policy(t, &t[n..name_end], table, table_end) {
            Some(fact) => (vec![fact], None),
            None => (Vec::new(), Some(NOT_UNDERSTOOD)),
        };
    }
    if words(t, 0, &["alter", "table"]).is_some_and(|e| boundary(t, e)) {
        return match alter_table_parts(t) {
            Some((n, end, body)) => alter_table(&t[n..end], &t[body..]),
            None => (Vec::new(), Some(UNTRACKED)),
        };
    }
    (Vec::new(), None)
}

// --- output --------------------------------------------------------------------------------------------------------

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

fn opt_json_str(v: Option<&str>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".into(),
    }
}

fn fact_json(fact: &Fact, file: &str, line: usize) -> String {
    let tail = format!(
        "\"source\":{{\"file\":{},\"line\":{}}},\"method\":{},\"supported_version\":{}}}",
        json_escape(file), line, json_escape(RULE), json_escape(SUPPORTED_VERSION)
    );
    match fact {
        Fact::Table(name) => format!("{{\"kind\":\"table\",\"name\":{},{}", json_escape(name), tail),
        Fact::Rls(table, enabled) => {
            format!("{{\"kind\":\"rls\",\"table\":{},\"enabled\":{},{}", json_escape(table), enabled, tail)
        }
        Fact::Policy { name, table, permissive, command, roles, using, with_check } => {
            let roles: Vec<String> = roles.iter().map(|r| json_escape(r)).collect();
            format!(
                "{{\"kind\":\"policy\",\"name\":{},\"table\":{},\"permissive\":{},\"command\":{},\"roles\":[{}],\"using\":{},\"with_check\":{},{}",
                json_escape(name), json_escape(table), permissive, json_escape(command), roles.join(","),
                opt_json_str(using.as_deref()), opt_json_str(with_check.as_deref()), tail
            )
        }
    }
}

fn unresolved_json(file: &str, line: usize, reason: &str) -> String {
    format!("{{\"file\":{},\"line\":{},\"reason\":{}}}", json_escape(file), line, json_escape(reason))
}

/// Python reads the files with universal newlines: "\r\n" and a lone "\r" are "\n".
fn universal_newlines(text: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') { chars.next(); }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

/// `extract_facts` of one file's text: its facts and its unresolved entries, as JSON objects.
fn scan_text(file: &str, text: &str) -> (Vec<String>, Vec<String>) {
    let chars = universal_newlines(text);
    let (statements, unclosed) = split_statements(&chars);
    let mut facts = Vec::new();
    let mut unresolved = Vec::new();
    for st in &statements {
        let (found, reason) = read(&st.text);
        facts.extend(found.iter().map(|f| fact_json(f, file, st.line)));
        if let Some(reason) = reason { unresolved.push(unresolved_json(file, st.line, reason)); }
    }
    if let Some(line) = unclosed {
        unresolved.push(unresolved_json(file, line, "string, comment or $-quote is never closed"));
    }
    (facts, unresolved)
}

fn scan_migrations(project: &Path) -> (Vec<String>, Vec<String>) {
    let mig_dir = project.join("supabase").join("migrations");
    let mut names: Vec<String> = match fs::read_dir(&mig_dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".sql")).collect(),
        Err(_) => return (Vec::new(), Vec::new()),
    };
    names.sort();
    let mut facts = Vec::new();
    let mut unresolved = Vec::new();
    for name in names {
        let rel = format!("supabase/migrations/{name}");
        match fs::read_to_string(mig_dir.join(&name)) {
            Ok(text) => {
                let (f, u) = scan_text(&rel, &text);
                facts.extend(f);
                unresolved.extend(u);
            }
            Err(_) => unresolved.push(unresolved_json(&rel, 0, "file could not be read")),
        }
    }
    (facts, unresolved)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        let _ = writeln!(io::stderr(), "usage: maz-extract <project_dir>");
        std::process::exit(2);
    }
    let (facts, unresolved) = scan_migrations(Path::new(&args[1]));
    println!("{{\"rule\":{},\"facts\":[{}],\"unresolved\":[{}]}}", json_escape(RULE), facts.join(","),
             unresolved.join(","));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    #[test]
    fn splits_sql_respecting_comments_and_dollar_quotes() {
        let sql = chars("-- comment; ignored\nCREATE TABLE public.docs (id int);\n/* nested /* ; */ */ DO $$ BEGIN PERFORM 1; END $$;");
        let (stmts, unclosed) = split_statements(&sql);
        assert!(unclosed.is_none());
        assert_eq!(stmts.len(), 2);
        assert_eq!(stmts[0].line, 2);
        assert!(text_of(&stmts[1].text).starts_with("DO $$"));
    }

    #[test]
    fn parses_create_policy_clauses() {
        let (facts, unresolved) = scan_text(
            "m.sql",
            r#"create policy "tenant members read documents" on public.documents for select to authenticated using (tenant_id = auth.uid());"#,
        );
        assert!(unresolved.is_empty());
        let fact = &facts[0];
        assert!(fact.contains(r#""kind":"policy""#));
        assert!(fact.contains(r#""name":"tenant members read documents""#));
        assert!(fact.contains(r#""table":"public.documents""#));
        assert!(fact.contains(r#""command":"select""#));
        assert!(fact.contains(r#""roles":["authenticated"]"#));
        assert!(fact.contains(r#""using":"tenant_id = auth.uid()""#));
    }

    #[test]
    fn detects_unclosed_comment_or_quote() {
        let (_, unclosed) = split_statements(&chars("CREATE TABLE public.x (id int); /* never closed"));
        assert_eq!(unclosed, Some(1));
    }

    #[test]
    fn text_that_is_not_ascii_does_not_panic() {
        for sql in ["租戶 schemapublic.t", "租戶if not exists\n; do disable row level security'rename to u",
                    ";租戶policy '' (", "create policy \"租戶\" on public.t using (name = '租戶');", "é", "do租戶"] {
            let _ = scan_text("m.sql", sql);
        }
    }

    #[test]
    fn row_level_security_inside_a_string_is_no_fact() {
        let (facts, unresolved) =
            scan_text("m.sql", "alter table public.t add column note text default 'enable row level security';");
        assert!(facts.is_empty());
        assert!(unresolved.is_empty());
    }

    #[test]
    fn a_dollar_right_after_a_word_is_part_of_it() {
        // '$' is an identifier character in PostgreSQL: DO$$ is one identifier and no do block, and the second
        // "$$" opens a $-quote that is never closed, as in extract.py
        let (_, unresolved) = scan_text("m.sql", "DO$$ begin null; end $$;");
        assert_eq!(unresolved.len(), 1);
        assert!(unresolved[0].contains("never closed"));
    }

    #[test]
    fn each_action_of_an_alter_table_is_read() {
        let (facts, _) = scan_text("m.sql", "alter table public.t enable row level security, disable row level security;");
        assert_eq!(facts.len(), 2);
        assert!(facts[0].contains(r#""enabled":true"#));
        assert!(facts[1].contains(r#""enabled":false"#));
    }
}
