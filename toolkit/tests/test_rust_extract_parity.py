"""Rust and Python extractors, held to the same output (CODING_STANDARDS rule 16, #141).

rust/maz-extract is a port of toolkit/extract.py. These tests give both the same SQL and require the same facts
and the same unresolved entries, in the same order with the same lines: a fixed corpus written by hand, and SQL
put together from fragments with fixed seeds. They show agreement on these inputs, not on every input.
Skipped when the binary is not built (`cargo build --locked --manifest-path rust/Cargo.toml`); CI builds it.
"""
import random
import tempfile
import unittest
from pathlib import Path

from toolkit import extract, rust_bridge

# Each a migration file. The first three kinds are where the two differed before the port (#141): text in a string
# read as row level security, a do block without a space, and text that is not ASCII (the Rust one panicked).
CASES = {
 'plain': "create table public.t (id int);\nalter table public.t enable row level security;\ncreate policy p on public.t for select to authenticated using (true);",
 'rls in string literal': "insert into public.log values ('alter table public.t enable row level security');",
 'rls in comment text of alter': "alter table public.t add column note text default 'enable row level security';",
 'comment on mentions rls': "comment on table public.t is 'enable row level security later';",
 'do no space': "DO$$ begin execute 'create table public.x (id int)'; end $$;",
 'do tagged': "do $body$ begin null; end $body$;",
 'do language first': "do language plpgsql $$ begin null; end $$;",
 'function body creates table': "create function public.f() returns void language plpgsql as $$ begin create table public.y (id int); end $$;",
 'function harmless': "create function public.g() returns int language sql as $$ select 1 $$;",
 'function or replace': "create or replace function public.h() returns void language plpgsql as $$ begin alter table public.t enable row level security; end $$;",
 'security definer function': "create function public.s() returns void security definer language sql as $$ select 1 $$;",
 'disable rls': "alter table public.t disable row level security;",
 'force rls': "alter table public.t force row level security;",
 'no force rls': "alter table public.t no force row level security;",
 'alter if exists only': "alter table if exists only public.t enable row level security;",
 'unqualified table': "create table t (id int);",
 'unqualified alter': "alter table t enable row level security;",
 'quoted idents': 'create table "Public"."My Table" (id int);\nalter table "Public"."My Table" enable row level security;',
 'policy restrictive all': "create policy p2 on public.t as restrictive for all to anon, authenticated using (a = b) with check (c = d);",
 'policy no roles': "create policy p3 on public.t using (true);",
 'policy nested parens strings': "create policy p4 on public.t for update using ((a = 'x)y') and (b in (select 1)));",
 'policy unknown clause': "create policy p5 on public.t for select to authenticated using (true) garbage;",
 'policy quoted name': 'create policy "my policy" on public.t for delete using (auth.uid() = owner_id);',
 'policy to public keyword': "create policy p6 on public.t for insert to public with check (true);",
 'policy current_user': "create policy p7 on public.t to current_user using (true);",
 'drop table': "drop table public.t;",
 'drop policy': "drop policy p on public.t;",
 'alter policy': "alter policy p on public.t using (false);",
 'rename table': "alter table public.t rename to u;",
 'set schema': "alter table public.t set schema other;",
 'drop schema': "drop schema public cascade;",
 'alter schema': "alter schema public rename to pub;",
 'unclosed string': "create table public.t (id int);\ninsert into public.t values ('never closed);",
 'unclosed comment': "create table public.t (id int); /* open",
 'unclosed dollar': "do $$ begin null;",
 'nested comment': "/* a /* b */ c */ create table public.t (id int);",
 'line comment with semicolon': "create table public.t -- a; b\n (id int);",
 'e-string': "insert into public.l values (E'it\\'s; fine'); create table public.t (id int);",
 'create table if not exists': "create table if not exists public.t (id int);",
 'create unlogged': "create unlogged table public.t (id int);",
 'create temp table': "create temp table tt (id int);",
 'create table as': "create table public.c as select 1;",
 'partition of': "create table public.p1 partition of public.p for values in (1);",
 'create view': "create view public.v as select 1;",
 'grant': "grant select on public.t to anon;",
 'upper case': "CREATE TABLE PUBLIC.T (ID INT);\nALTER TABLE PUBLIC.T ENABLE ROW LEVEL SECURITY;\nCREATE POLICY P ON PUBLIC.T FOR SELECT USING (TRUE);",
 'multi statements one line': "create table public.a (i int); create table public.b (i int);",
 'alter table multiple actions': "alter table public.t enable row level security, force row level security;",
 'cjk': "create policy \"租戶\" on public.t using (name = '租戶');",
 'crlf': "create table public.t (id int);\r\nalter table public.t enable row level security;\r\n",
 'create procedure': "create procedure public.pr() language plpgsql as $$ begin create policy z on public.t using (true); end $$;",
 'trigger function': "create trigger tr after insert on public.t for each row execute function public.f();",
 'alter table enable trigger': "alter table public.t enable trigger all;",
 'alter table owner': "alter table public.t owner to postgres;",
 'policy with comment inside': "create policy p8 on public.t /* c */ for select using (true);",
 'empty file': "",
 'only comments': "-- nothing\n/* here */",
}

CASES.update({
 'starts with cjk': "租戶 schemapublic.t",
 'cjk before a quote': "租戶if not exists\n; do disable row level security'rename to u",
 'cjk policy keyword': ";租戶policy '' (",
 'do before a comma': "DO,\nE'a\\'b'\nall",
 'do before cjk is no do block': "do租戶 $$ x $$;",
 'kelvin sign is a letter to the patterns': "ALTER TABLE\n\u212a function f() only",
 'dotted i inside a name': "alter table public.qalter\u0130f x",
 'long s spells security': "alter table public.t enable row level \u017fecurity;",
 'lone carriage returns are newlines': "create table public.a (i int);\r-- c\rcreate table public.b (i int);",
 'crlf inside a condition': "create policy p on public.t using (a =\r\n b);",
 'many spaces between keywords': "alter   table\tpublic.t   enable\n row   level\tsecurity;",
 'function body with odd spacing': "create function public.f() returns void as $$ create\n\ttable public.y (i int) $$ language sql;",
 'alter table two actions': "alter table public.t enable row level security, disable row level security;",
 'alter table empty action': "alter table public.t enable row level security,;",
 'alter table star': "alter table public.t * enable row level security;",
 'alter table if exists without a name': "alter table if exists x",
 'alter table nothing after the name': "alter table public.t",
 'create table named if': "create table if (i int);",
 'policy roles then using without a space': "create policy p on public.t to authenticatedusing (true);",
 'policy role list with a quoted role': 'create policy p on public.t to "Role A", anon using (true);',
 'policy empty role': "create policy p on public.t to , anon using (true);",
 'policy using without parentheses': "create policy p on public.t using true;",
 'policy unbalanced': "create policy p on public.t using ((true);",
 'policy table spaced dot': "create policy p on public . t for all using (true);",
 'policy unqualified table': "create policy p on t using (true);",
 'policy with check only': "create policy p on public.t for insert with check (owner_id = auth.uid());",
 'quoted name with a doubled quote': 'create table public."a""b" (i int);',
 'non-breaking space is space': "alter\u00a0table public.t enable row level security;",
})

FRAG = ["create", "alter", "drop", "table", "policy", "function", "procedure", "schema", "do", "DO", "or replace", "if exists", "if not exists", "only",
        "unlogged", "public.t", "t", '"Pub"."T x"', "p", '"my p"', "on", "for", "select", "all", "update", "to", "authenticated", "anon, authenticated", "public",
        "using", "with check", "(true)", "(a = 'x;y')", "((a) and (b))", "as", "restrictive", "permissive", "enable row level security", "disable row level security",
        "force row level security", "rename to u", "set schema s", "add column c text default 'enable row level security'", ";", ";", ";", "\n", "\n", " ", " ",
        "$$", "$$ begin null; end $$", "$b$ create table public.z (i int); $b$", "'", "''", "'it''s'", "E'a\\'b'", "--c;\n", "/* x */", "/* /* n */ */", "/*",
        "language plpgsql", "returns void", "(", ")", ",", "租戶", "\r\n", "\t", "execute", "comment on table public.t is 'x'", "insert into public.l values ('row level security')",
        "\r", "*", ".", "public . t", '"a""b"', '""', '"', "no force row level security", "row  level\nsecurity", "enable row level security,", "check", "with", "insert", "delete",
        "current_user", "t$x", "$", "$x$", "e'", "E", "\x1c", "\xa0", "\u3000", "\u017fecurity", "\u212a", "\u0130f", "CREATE", "ALTER TABLE", "Policy", "²", "é", "_x", "9", "\\",
        "create table public.q (i int)", "alter table public.q", "create policy pq on public.q", "to", "using (x)", "with check (y)", "for select", "as restrictive", "rename", "set schema",
        "if", "not", "exists", "replace", "or", "function f()", "drop table", "alter policy", "drop schema", "-- x", "*/", "/* a */"]

CLAUSES = (["", " as permissive", " as restrictive", " AS  Restrictive", " as other"],
           ["", " for all", " for select", " for insert", " for update", " for delete", " FOR\nSELECT", " for truncate"],
           ["", " to authenticated", " to anon, authenticated", ' to "Role A"', " to public", " to current_user", " to ,", " to a b"],
           ["", " using (true)", " using ( a = 'x)y' )", " using ((a) and (b in (select 1)))", " using(true)", " using true", " using (租戶 = 1)"],
           ["", " with check (true)", " with check ( c = d )", " with  check(e)", " with check", " check (x)"],
           ["", ";", " ;", " garbage;", "\n"])
ACTIONS = ["enable row level security", "disable row level security", "force row level security",
           "no force row level security", "rename to u", "set schema s", "owner to postgres", "enable trigger all",
           "add column c text default 'enable row level security'", "add constraint k check (a > (1))", "",
           "ENABLE  ROW\nLEVEL SECURITY", "enable row level security x", "row level security"]
TABLES = ["public.t", "t", '"Pub"."T x"', "public . t", "only public.t", "if exists public.t", "if exists only public.t",
          "public.t *", "租戶.t"]


def generated(seed, count):
    """Migration texts put together with one seed: fragments in any order, then policies and ALTER TABLEs
    built clause by clause, each clause sometimes a malformed one."""
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        out.append(''.join(rng.choice(FRAG) + rng.choice([' ', ' ', '', '\n']) for _ in range(rng.randint(1, 14))))
    for _ in range(count):
        name = rng.choice(['p', '"my p"', 'P2', '"a""b"', ''])
        out.append(f'create policy {name} on {rng.choice(TABLES)}' + ''.join(rng.choice(c) for c in CLAUSES))
    for _ in range(count):
        actions = ', '.join(rng.choice(ACTIONS) for _ in range(rng.randint(1, 3)))
        out.append(f'alter table {rng.choice(TABLES)} {actions}{rng.choice([";", "", " ;"])}')
    return out


def both(texts):
    """What the two extractors make of the texts, each a migration file of one project: (python, rust)."""
    with tempfile.TemporaryDirectory() as d:
        migrations = Path(d) / 'supabase' / 'migrations'
        migrations.mkdir(parents=True)
        for n, text in enumerate(texts):
            (migrations / f'{n:05d}.sql').write_bytes(text.encode('utf-8'))  # bytes: no newline translation on the way in
        return extract.extract_facts(extract.read_migrations(d)), rust_bridge.run_extract(d)


def by_file(result):
    files = {}
    for fact in result['facts']:
        files.setdefault(fact['source']['file'], []).append(('fact', fact))
    for entry in result['unresolved']:
        files.setdefault(entry['file'], []).append(('unresolved', entry))
    return files


@unittest.skipIf(rust_bridge.find_binary('maz-extract') is None, 'maz-extract binary not built')
class TheTwoExtractorsAgree(unittest.TestCase):
    def assert_same(self, texts, names=None):
        python, rust = both(texts)
        self.assertEqual(rust['rule'], python['rule'])
        if rust['facts'] != python['facts'] or rust['unresolved'] != python['unresolved']:
            py_files, rs_files = by_file(python), by_file(rust)
            for n, text in enumerate(texts):  # name the first text they differ on, not two long lists
                file = f'supabase/migrations/{n:05d}.sql'
                self.assertEqual(rs_files.get(file), py_files.get(file), f'{(names or {}).get(n, n)}: {text!r}')
        self.assertEqual(rust['facts'], python['facts'])
        self.assertEqual(rust['unresolved'], python['unresolved'])
        return python

    def test_on_the_corpus(self):
        names = dict(enumerate(CASES))
        python = self.assert_same(list(CASES.values()), names)
        # the corpus is not trivially the same: it yields facts and every kind of unresolved reason
        self.assertGreater(len(python['facts']), 20)
        self.assertEqual({u['reason'] for u in python['unresolved']}, {
            'do block runs SQL that is not read', 'function or procedure body may change tables or policies and is not read',
            'statement changes a table or policy that is not tracked', 'table name has no schema',
            'policy statement not understood', 'string, comment or $-quote is never closed'})

    def test_what_differed_before_the_port_now_agrees_and_is_right(self):
        python, rust = both(["alter table public.t add column note text default 'enable row level security';",
                             "DO$$ begin execute 'create table public.x (id int)'; end $$;",
                             "租戶 schemapublic.t"])
        self.assertEqual((rust['facts'], rust['unresolved']), (python['facts'], python['unresolved']))
        self.assertEqual(rust['facts'], [])  # text inside a string turns no row level security on
        # '$' is an identifier character in PostgreSQL: DO$$ is one identifier, no do block, and the second $$
        # opens a quote that is never closed; the file is unresolved either way
        self.assertEqual([u['reason'] for u in rust['unresolved']], ['string, comment or $-quote is never closed'])

    def test_the_character_classes_are_postgresql_s_not_a_unicode_table(self):
        # 〈定義：擷取結果〉 字元類別: the same in both, whatever Unicode version each ships with
        texts = ['create policy \u0130x on public.t for select using (true);',  # İx keeps its İ
                 'create table public.\u212aelvin (id int);', 'create table public.\u017fecrets (id int);',
                 'create table public.t\u0131 (i int);', 'create table \u79df\u6236.\u8868 (i int);',
                 'alter\u00a0table public.t enable row level security;',  # no space: one identifier
                 'create\u3000table public.u (i int);', 'create table public.v\u00b2 (i int);',
                 'create table public.\U00031350 (i int);',  # CJK extension H
                 'CREATE POLICY P ON Public.T USING (true);', 'create policy p on public.t$x using (true);',
                 'create table public.w (i int);\x1c', 'create table\x0bpublic.y (i int);']
        python, rust = both(texts)
        self.assertEqual((rust['facts'], rust['unresolved']), (python['facts'], python['unresolved']))
        names = {f['source']['file']: (f.get('name'), f.get('table')) for f in python['facts']}
        self.assertEqual(names['supabase/migrations/00000.sql'], ('\u0130x', 'public.t'))
        self.assertEqual(names['supabase/migrations/00001.sql'], ('public.\u212aelvin', None))
        self.assertEqual(names['supabase/migrations/00009.sql'], ('p', 'public.t'))
        self.assertEqual(names['supabase/migrations/00010.sql'], ('p', 'public.t$x'))
        self.assertEqual(names['supabase/migrations/00012.sql'], ('public.y', None))  # a vertical tab is space
        self.assertNotIn('supabase/migrations/00005.sql', names)
        self.assertNotIn('supabase/migrations/00006.sql', names)

    def test_on_sql_put_together_from_fragments(self):
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                python = self.assert_same(generated(seed, 250))
                kinds = {f['kind'] for f in python['facts']}
                self.assertEqual(kinds, {'table', 'rls', 'policy'})  # the generator reaches every kind of fact

    def test_a_file_that_is_not_utf8_is_unresolved_in_both(self):
        with tempfile.TemporaryDirectory() as d:
            migrations = Path(d) / 'supabase' / 'migrations'
            migrations.mkdir(parents=True)
            (migrations / '001.sql').write_bytes(b'create table public.t (i int);\xff')
            (migrations / '002.sql').write_bytes(b'create table public.u (i int);')
            python, rust = extract.extract_facts(extract.read_migrations(d)), rust_bridge.run_extract(d)
        self.assertEqual((rust['facts'], rust['unresolved']), (python['facts'], python['unresolved']))
        self.assertEqual([u['reason'] for u in rust['unresolved']], ['file could not be read'])

    def test_a_project_without_migrations_gives_nothing_in_both(self):
        with tempfile.TemporaryDirectory() as d:
            python, rust = extract.extract_facts(extract.read_migrations(d)), rust_bridge.run_extract(d)
        self.assertEqual((rust['facts'], rust['unresolved']), (python['facts'], python['unresolved']), ([], []))


SCAN_SHAPES = {
    'private key header without an end': '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n',
    'BEGIN without a header end': '-----BEGIN something\n',
    'complete private key blocks': '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n',
    'supabase secrets': 'k = sb_secret_ABCDEFGHIJKLMNOPQRST\n',
    'connection strings': 'postgres://user:hunter2pass@db.example/x\n',
    'assigned secrets': 'API_KEY = "abcdefghijklmnop1234"\n',
}


@unittest.skipIf(rust_bridge.find_binary('maz-secrets') is None, 'maz-secrets binary not built')
class TheRustScannerDoesNotSlowDownWithTheNumberOfHits(unittest.TestCase):
    """#142: the scan looked at every earlier hit for each new one, counted lines from the start of the text for
    each, and searched to the end of the text again for every unfinished private-key header. A megabyte of any
    of these shapes took 10 to 80 seconds; it takes about one. The bound is loose on purpose: it tells linear
    from quadratic, it is not a benchmark."""
    BOUND_SECONDS = 15

    def test_a_megabyte_of_hits_or_of_unfinished_headers_is_scanned_in_seconds(self):
        import time
        scanner = rust_bridge.RustScanner(b'x' * 16, timeout=self.BOUND_SECONDS)
        for name, unit in SCAN_SHAPES.items():
            with self.subTest(name):
                text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
                began = time.monotonic()
                masked, hits = scanner.mask(text)  # ScanFailed when it takes longer than the bound
                self.assertLess(time.monotonic() - began, self.BOUND_SECONDS)
                if name not in ('private key header without an end', 'BEGIN without a header end'):
                    self.assertGreater(len(hits), 5000)
                    self.assertNotIn('ABCDEFGHIJKLMNOPQRST', masked)

    def test_a_megabyte_of_the_shapes_that_were_slow_for_the_python_scanner_is_scanned_in_seconds(self):
        # v2 follows the Python rules, and with them the shapes their patterns were slow on (test_secrets)
        import time
        from toolkit.tests.test_secrets import SLOW_SHAPES
        scanner = rust_bridge.RustScanner(b'x' * 16, timeout=self.BOUND_SECONDS)
        for name, unit in {**SLOW_SHAPES, 'boundaries that fail': 'Xsk-', 'names after a word': 'xghp_'}.items():
            with self.subTest(name):
                text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
                began = time.monotonic()
                scanner.mask(text)  # ScanFailed when it takes longer than the bound
                self.assertLess(time.monotonic() - began, self.BOUND_SECONDS)

    def test_a_megabyte_stretch_of_jwt_starts_is_scanned_in_seconds(self):
        # A JWT's first part, and what follows it, were worked out again for every "eyJ" of a stretch: 120 KB of
        # them took 12 seconds, whether the rest failed, named no service role or overlapped a private key.
        import base64
        import json
        import time

        def part(d):
            return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
        service_role = f'.eyJ{part({"role": "service_role"})[3:]}.{"s" * 20}'
        stretches = {
            'nothing after the first part': ('eyJ' * 333_333, 0),
            'a token that names no service role': ('eyJ' * 333_333 + f'.eyJ{part({"role": "anon"})[3:]}.{"s" * 20}', 0),
            'a token inside a private key': ('-----BEGIN PRIVATE KEY-----\n' + 'eyJ' * 333_333 + service_role
                                             + '-----END PRIVATE KEY-----', 1),
            'a service role token': ('eyJ' * 333_333 + service_role, 1),
        }
        scanner = rust_bridge.RustScanner(b'x' * 16, timeout=self.BOUND_SECONDS)
        for name, (text, found) in stretches.items():
            with self.subTest(name):
                began = time.monotonic()
                _, hits = scanner.mask(text)  # ScanFailed when it takes longer than the bound
                self.assertLess(time.monotonic() - began, self.BOUND_SECONDS)
                self.assertEqual(len(hits), found)

    def test_the_hits_of_a_large_text_are_in_order_with_their_lines(self):
        scanner = rust_bridge.RustScanner(b'x' * 16)
        text = ''.join(f'line {n}\nk = sb_secret_{n:020d}\n' for n in range(2000))
        _, hits = scanner.mask(text)
        self.assertEqual([h['line'] for h in hits], [2 * n + 2 for n in range(2000)])


if __name__ == '__main__':
    unittest.main()
