#![forbid(unsafe_code)]
//! Deterministic SQL RLS fact extractor for `supabase/migrations/*.sql` (TK-ARC-004, TK-DAT-007, ADR-0003).
//!
//! Zero external crates, zero `unsafe`. Achieves parity with `toolkit/extract.py`:
//! extracts `table`, `rls`, and `policy` (permissive, command, roles, using, with_check),
//! and flags `do` blocks, `create function/procedure` bodies that may alter tables/policies,
//! `drop/alter policy/table/schema`, and unclosed comments/quotes as `unresolved`.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

const RULE: &str = "sql-rls-v1";
const SUPPORTED_VERSION: &str = "postgresql-17";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Statement {
    line: usize,
    text: String,
}

fn is_e_quote(bytes: &[u8], i: usize) -> bool {
    bytes[i] == b'\''
        && i > 0
        && matches!(bytes[i - 1], b'e' | b'E')
        && !(i > 1 && (bytes[i - 2].is_ascii_alphanumeric() || matches!(bytes[i - 2], b'_' | b'$')))
}

fn quoted_end(text: &str, i: usize) -> Option<isize> {
    let bytes = text.as_bytes();
    let c = bytes[i];
    if c == b'\'' || c == b'"' {
        let escapes = is_e_quote(bytes, i);
        let mut end = i + 1;
        while end < bytes.len() {
            if escapes && bytes[end] == b'\\' {
                end += 2;
            } else if bytes[end] == c && end + 1 < bytes.len() && bytes[end + 1] == c {
                end += 2;
            } else if bytes[end] == c {
                return Some((end + 1) as isize);
            } else {
                end += 1;
            }
        }
        return Some(-1);
    }
    if c == b'$' && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'$'))) {
        let mut j = i + 1;
        if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
            j += 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
        }
        if j < bytes.len() && bytes[j] == b'$' {
            let tag = &text[i..=j];
            return match text[j + 1..].find(tag) {
                Some(rel) => Some((j + 1 + rel + tag.len()) as isize),
                None => Some(-1),
            };
        }
    }
    None
}

fn split_statements(text: &str) -> (Vec<Statement>, Option<usize>) {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut line: usize = 1;
    let mut start: Option<usize> = None;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"--") {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let mut depth = 1usize;
            let mut end = i + 2;
            while end < bytes.len() && depth > 0 {
                if bytes[end..].starts_with(b"/*") { depth += 1; end += 2; }
                else if bytes[end..].starts_with(b"*/") { depth -= 1; end += 2; }
                else { end += 1; }
            }
            if depth > 0 { return (out, Some(line)); }
            if start.is_some() { buf.push(' '); }
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if let Some(q_end) = quoted_end(text, i) {
            if q_end < 0 { return (out, Some(line)); }
            let end = q_end as usize;
            let seg = &text[i..end];
            if start.is_none() { start = Some(line); }
            buf.push_str(seg);
            line += seg.bytes().filter(|&b| b == b'\n').count();
            i = end;
            continue;
        }
        if bytes[i] == b';' {
            if let Some(s_line) = start {
                let trimmed = buf.trim().to_string();
                if !trimmed.is_empty() {
                    out.push(Statement { line: s_line, text: trimmed });
                }
            }
            buf.clear();
            start = None;
            i += 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        if start.is_none() && !ch.is_whitespace() { start = Some(line); }
        if start.is_some() { buf.push(ch); }
        if ch == '\n' { line += 1; }
        i += ch.len_utf8();
    }
    if let Some(s_line) = start {
        let trimmed = buf.trim().to_string();
        if !trimmed.is_empty() {
            out.push(Statement { line: s_line, text: trimmed });
        }
    }
    (out, None)
}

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

fn unquote_ident(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        t[1..t.len() - 1].replace("\"\"", "\"")
    } else {
        t.to_ascii_lowercase()
    }
}

fn read_ident(text: &str, mut i: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
    if i >= bytes.len() { return None; }
    if bytes[i] == b'"' {
        let end = quoted_end(text, i)?;
        if end < 0 { return None; }
        let end = end as usize;
        return Some((unquote_ident(&text[i..end]), end));
    }
    if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
        let start = i;
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$')) {
            i += 1;
        }
        return Some((text[start..i].to_ascii_lowercase(), i));
    }
    None
}

fn read_qualified(text: &str, i: usize) -> Option<(Option<String>, usize)> {
    let (first, mut pos) = read_ident(text, i)?;
    let bytes = text.as_bytes();
    let save = pos;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() { pos += 1; }
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let (second, end) = read_ident(text, pos)?;
        return Some((Some(format!("{first}.{second}")), end));
    }
    Some((None, save))
}

fn read_word_ci(text: &str, mut i: usize, word: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
    let end = i + word.len();
    if end <= bytes.len() && text[i..end].eq_ignore_ascii_case(word)
        && (end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_'))
    {
        Some(end)
    } else {
        None
    }
}

fn read_paren_expr(text: &str, mut i: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
    if i >= bytes.len() || bytes[i] != b'(' { return None; }
    let start = i + 1;
    let mut depth = 1usize;
    i += 1;
    while i < bytes.len() && depth > 0 {
        if let Some(q_end) = quoted_end(text, i) {
            if q_end < 0 { return None; }
            i = q_end as usize;
            continue;
        }
        if bytes[i] == b'(' { depth += 1; }
        else if bytes[i] == b')' { depth -= 1; }
        i += 1;
    }
    if depth != 0 { return None; }
    Some((text[start..i - 1].trim().to_string(), i))
}

fn parse_policy(stmt: &str, rel: &str, line: usize) -> Result<String, &'static str> {
    let mut pos = read_word_ci(stmt, 0, "create").ok_or("policy statement not understood")?;
    pos = read_word_ci(stmt, pos, "policy").ok_or("policy statement not understood")?;
    let (name, next) = read_ident(stmt, pos).ok_or("policy statement not understood")?;
    pos = read_word_ci(stmt, next, "on").ok_or("policy statement not understood")?;
    let (qual, next) = read_qualified(stmt, pos).ok_or("policy statement not understood")?;
    let table = qual.ok_or("table name has no schema")?;
    pos = next;

    let mut permissive = true;
    if let Some(p) = read_word_ci(stmt, pos, "as") {
        if let Some(p2) = read_word_ci(stmt, p, "permissive") { permissive = true; pos = p2; }
        else if let Some(p2) = read_word_ci(stmt, p, "restrictive") { permissive = false; pos = p2; }
        else { return Err("policy statement not understood"); }
    }

    let mut command = "all";
    if let Some(p) = read_word_ci(stmt, pos, "for") {
        if let Some(p2) = read_word_ci(stmt, p, "all") { command = "all"; pos = p2; }
        else if let Some(p2) = read_word_ci(stmt, p, "select") { command = "select"; pos = p2; }
        else if let Some(p2) = read_word_ci(stmt, p, "insert") { command = "insert"; pos = p2; }
        else if let Some(p2) = read_word_ci(stmt, p, "update") { command = "update"; pos = p2; }
        else if let Some(p2) = read_word_ci(stmt, p, "delete") { command = "delete"; pos = p2; }
        else { return Err("policy statement not understood"); }
    }

    let mut roles = Vec::new();
    if let Some(mut p) = read_word_ci(stmt, pos, "to") {
        loop {
            let (role, next_p) = read_ident(stmt, p).ok_or("policy statement not understood")?;
            roles.push(role);
            p = next_p;
            let bytes = stmt.as_bytes();
            while p < bytes.len() && bytes[p].is_ascii_whitespace() { p += 1; }
            if p < bytes.len() && bytes[p] == b',' { p += 1; } else { break; }
        }
        pos = p;
    } else {
        roles.push("public".into());
    }

    let mut using_expr: Option<String> = None;
    if let Some(p) = read_word_ci(stmt, pos, "using") {
        let (expr, next_p) = read_paren_expr(stmt, p).ok_or("policy statement not understood")?;
        using_expr = Some(expr);
        pos = next_p;
    }

    let mut with_check: Option<String> = None;
    if let Some(p) = read_word_ci(stmt, pos, "with") {
        let p2 = read_word_ci(stmt, p, "check").ok_or("policy statement not understood")?;
        let (expr, next_p) = read_paren_expr(stmt, p2).ok_or("policy statement not understood")?;
        with_check = Some(expr);
        pos = next_p;
    }

    if !stmt[pos..].trim().is_empty() {
        return Err("policy statement not understood");
    }

    let roles_json: Vec<String> = roles.iter().map(|r| json_escape(r)).collect();
    Ok(format!(
        "{{\"kind\":\"policy\",\"name\":{},\"table\":{},\"permissive\":{},\"command\":{},\"roles\":[{}],\"using\":{},\"with_check\":{},\"source\":{{\"file\":{},\"line\":{}}},\"method\":{},\"supported_version\":{}}}",
        json_escape(&name),
        json_escape(&table),
        permissive,
        json_escape(command),
        roles_json.join(","),
        opt_json_str(using_expr.as_deref()),
        opt_json_str(with_check.as_deref()),
        json_escape(rel),
        line,
        json_escape(RULE),
        json_escape(SUPPORTED_VERSION),
    ))
}

fn scan_migrations(project: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let mig_dir = project.join("supabase").join("migrations");
    let mut paths: Vec<_> = match fs::read_dir(&mig_dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect(),
        Err(_) => return Ok((Vec::new(), Vec::new())),
    };
    paths.sort();
    let mut facts = Vec::new();
    let mut unresolved = Vec::new();
    for path in paths {
        let rel = path.strip_prefix(project).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => {
                unresolved.push(format!("{{\"file\":{},\"line\":0,\"reason\":\"file could not be read\"}}", json_escape(&rel)));
                continue;
            }
        };
        let (stmts, unclosed) = split_statements(&text);
        for st in stmts {
            let lower = st.text.to_ascii_lowercase();
            let tokens: Vec<&str> = lower.split_whitespace().collect();
            if tokens.first() == Some(&"do") {
                unresolved.push(format!("{{\"file\":{},\"line\":{},\"reason\":\"do block runs SQL that is not read\"}}", json_escape(&rel), st.line));
            } else if read_word_ci(&st.text, 0, "create").is_some()
                && (lower.contains("function ") || lower.contains("procedure "))
                && (tokens.get(1) == Some(&"function") || tokens.get(1) == Some(&"procedure")
                    || tokens.get(1..4) == Some(&["or", "replace", "function"])
                    || tokens.get(1..4) == Some(&["or", "replace", "procedure"]))
            {
                if lower.contains("create table") || lower.contains("create policy") || lower.contains("row level security") {
                    unresolved.push(format!(
                        "{{\"file\":{},\"line\":{},\"reason\":\"function or procedure body may change tables or policies and is not read\"}}",
                        json_escape(&rel), st.line
                    ));
                }
            } else if (tokens.first() == Some(&"drop") && matches!(tokens.get(1), Some(&"table" | &"policy" | &"schema")))
                || (tokens.first() == Some(&"alter") && matches!(tokens.get(1), Some(&"policy" | &"schema")))
            {
                unresolved.push(format!(
                    "{{\"file\":{},\"line\":{},\"reason\":\"statement changes a table or policy that is not tracked\"}}",
                    json_escape(&rel), st.line
                ));
            } else if read_word_ci(&st.text, 0, "create").and_then(|p| read_word_ci(&st.text, p, "policy")).is_some() {
                match parse_policy(&st.text, &rel, st.line) {
                    Ok(fact) => facts.push(fact),
                    Err(reason) => unresolved.push(format!(
                        "{{\"file\":{},\"line\":{},\"reason\":{}}}",
                        json_escape(&rel), st.line, json_escape(reason)
                    )),
                }
            } else if let Some(mut p) = read_word_ci(&st.text, 0, "create") {
                if let Some(p2) = read_word_ci(&st.text, p, "unlogged") { p = p2; }
                if let Some(mut p2) = read_word_ci(&st.text, p, "table") {
                    if let Some(p3) = read_word_ci(&st.text, p2, "if")
                        .and_then(|q| read_word_ci(&st.text, q, "not"))
                        .and_then(|q| read_word_ci(&st.text, q, "exists"))
                    {
                        p2 = p3;
                    }
                    match read_qualified(&st.text, p2) {
                        Some((Some(name), _)) => facts.push(format!(
                            "{{\"kind\":\"table\",\"name\":{},\"source\":{{\"file\":{},\"line\":{}}},\"method\":{},\"supported_version\":{}}}",
                            json_escape(&name), json_escape(&rel), st.line, json_escape(RULE), json_escape(SUPPORTED_VERSION)
                        )),
                        _ => unresolved.push(format!("{{\"file\":{},\"line\":{},\"reason\":\"table name has no schema\"}}", json_escape(&rel), st.line)),
                    }
                }
            } else if let Some(mut p) = read_word_ci(&st.text, 0, "alter").and_then(|q| read_word_ci(&st.text, q, "table")) {
                if let Some(q) = read_word_ci(&st.text, p, "if").and_then(|r| read_word_ci(&st.text, r, "exists")) { p = q; }
                if let Some(q) = read_word_ci(&st.text, p, "only") { p = q; }
                if let Some((qual, end_p)) = read_qualified(&st.text, p) {
                    let rest = st.text[end_p..].trim().to_ascii_lowercase();
                    if rest.contains("force row level security") || rest.contains("rename ") || rest.contains("set schema") {
                        unresolved.push(format!("{{\"file\":{},\"line\":{},\"reason\":\"statement changes a table or policy that is not tracked\"}}", json_escape(&rel), st.line));
                    } else if rest.contains("row level security") {
                        match qual {
                            Some(table) => {
                                let enabled = rest.contains("enable row level security");
                                facts.push(format!(
                                    "{{\"kind\":\"rls\",\"table\":{},\"enabled\":{},\"source\":{{\"file\":{},\"line\":{}}},\"method\":{},\"supported_version\":{}}}",
                                    json_escape(&table), enabled, json_escape(&rel), st.line, json_escape(RULE), json_escape(SUPPORTED_VERSION)
                                ));
                            }
                            None => unresolved.push(format!("{{\"file\":{},\"line\":{},\"reason\":\"table name has no schema\"}}", json_escape(&rel), st.line)),
                        }
                    }
                }
            }
        }
        if let Some(l) = unclosed {
            unresolved.push(format!("{{\"file\":{},\"line\":{},\"reason\":\"string, comment or $-quote is never closed\"}}", json_escape(&rel), l));
        }
    }
    Ok((facts, unresolved))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        let _ = writeln!(io::stderr(), "usage: maz-extract <project_dir>");
        std::process::exit(2);
    }
    match scan_migrations(Path::new(&args[1])) {
        Ok((facts, unresolved)) => {
            println!(
                "{{\"rule\":{},\"facts\":[{}],\"unresolved\":[{}]}}",
                json_escape(RULE),
                facts.join(","),
                unresolved.join(",")
            );
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "{e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_sql_respecting_comments_and_dollar_quotes() {
        let sql = "-- comment; ignored\nCREATE TABLE public.docs (id int);\n/* nested /* ; */ */ DO $$ BEGIN PERFORM 1; END $$;";
        let (stmts, unclosed) = split_statements(sql);
        assert!(unclosed.is_none());
        assert_eq!(stmts.len(), 2);
        assert_eq!(stmts[0].line, 2);
        assert!(stmts[1].text.starts_with("DO $$"));
    }

    #[test]
    fn parses_create_policy_clauses() {
        let sql = r#"create policy "tenant members read documents" on public.documents for select to authenticated using (tenant_id = auth.uid())"#;
        let fact = parse_policy(sql, "m.sql", 4).unwrap();
        assert!(fact.contains(r#""kind":"policy""#));
        assert!(fact.contains(r#""name":"tenant members read documents""#));
        assert!(fact.contains(r#""table":"public.documents""#));
        assert!(fact.contains(r#""command":"select""#));
        assert!(fact.contains(r#""roles":["authenticated"]"#));
        assert!(fact.contains(r#""using":"tenant_id = auth.uid()""#));
    }

    #[test]
    fn detects_unclosed_comment_or_quote() {
        let (_, unclosed) = split_statements("CREATE TABLE public.x (id int); /* never closed");
        assert_eq!(unclosed, Some(1));
    }
}
