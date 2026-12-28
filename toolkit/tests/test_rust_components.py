"""Cross-language parity and integration tests for Rust components (ADR-0002, ADR-0003)."""
import json
import sys
import unittest
from pathlib import Path

from toolkit import adapters, model_review, rust_bridge, secrets_scan
from toolkit.tests import jwts
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, blocks, files, output, sample_inventory

SAMPLES = Path(__file__).resolve().parents[2] / 'samples' / 'object-authz'


# A JWT is typed by json.loads of its payload (_jwt_type): what Python's json takes, refuses, and how it reads keys
JWT_EDGE_CASES = [jwts.with_payload(p) for p in (
    b'{"role":"service_role"}', b'{"role":"anon","role":"service_role"}', b'{"role":"service_role","role":"anon"}',
    b'{"r\\u006fle":"service\\u005frole"}', b'{"role":"service_role"} x', b'{"role":"service_role",}',
    b'{"a":NaN,"role":"service_role"}', b'{"a":-Infinity,"role":"service_role"}', b'{"a":01,"role":"service_role"}',
    b'{"a":' + b'9' * 4301 + b',"role":"service_role"}', b'{"a":' + b'9' * 4300 + b',"role":"service_role"}',
    b'{"a":"\x01","role":"service_role"}', b'{"a":"\\ud83d","role":"service_role"}', b'{"a":"\xed\xa0\x80","role":"service_role"}',
    b'{"a":"\xc0\x80","role":"service_role"}', b'{"role":"service_role"}\x0b', b'{"a":1e,"role":"service_role"}',
    b'{"role":"service_role", "a": {"role": "anon"}}')] + [jwts.with_payload(b'{"role":"service_role"}') + 'x']


class JwtEdgeCasesReachThePayload(unittest.TestCase):
    """The parity tests only compare the two scanners: were the cases never typed as JWTs, both would leave them
    alone and still agree. These are the ones json.loads reads as a service-role payload, by the built-in scanner."""

    def test_the_edge_cases_are_judged_by_their_payload(self):
        scanner = secrets_scan.Scanner(b'edge-case-salt-0123456789')
        judged = [i for i, case in enumerate(JWT_EDGE_CASES)
                  if [h['type'] for h in scanner.scan(case)] == ['supabase_service_role_jwt']]
        # judged: the last of two role keys (1, not 2), escapes in key and value (3), NaN and -Infinity (6, 7), an
        # integer of 4300 digits (10, not 4301 in 9), a lone surrogate as an escape and as raw bytes (12, 13), a
        # nested role that is not the payload's (17), and a token with a trailing x, which its signature part takes
        # in (18). Not: a trailing x or comma inside the payload (4, 5), 01 (8), a raw control character (11), an
        # overlong UTF-8 form (14), \x0b after the object, not JSON space (15), and 1e (16).
        self.assertEqual(judged, [0, 1, 3, 6, 7, 10, 12, 13, 17, 18])


class RustSecretsParityTests(unittest.TestCase):
    """`rust/maz-secrets` against Python `secrets_scan.Scanner` (CODING_STANDARDS rule 16).

    v2 of the Rust rules follows the Python ones rule by rule; these tests hold the two to the same hits and the
    same masked text on a fixed corpus and on text put together from the pieces of the rules with fixed seeds. They
    show agreement on these inputs, not on every input. A run masks with the Rust scanner
    (test_secrets.TheRunMasksWithMazSecrets), and the two keep their own rule versions."""

    def setUp(self):
        if rust_bridge.find_binary('maz-secrets') is None:
            self.skipTest('maz-secrets binary not built')
        self.salt = b'parity-test-salt-0123456789abcdef'
        self.py = secrets_scan.Scanner(self.salt)
        self.rs = rust_bridge.RustScanner(self.salt)

    def test_exact_parity_across_all_secret_types(self):
        sample_text = (
            'a="sb_secret_PLANTEDinSOURCE0123456789"\n'
            'b="sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
            'c="AIzaSyDummyKeyForTestingPurposes1234567"\n'
            'd="ghp_abcdefghijklmnopqrstuvwxyz012345"\n'
            'e="AKIAIOSFODNN7EXAMPLE"\n'
            't="sbp_' + '0123456789abcdef' * 2 + '01234567"\n'  # put together: no token is written out here
            f'f="{jwts.for_role("service_role")}"\n'
            f'pub="{jwts.for_role("anon")}"\n'
            'db="postgresql://postgres:hunter2-password@db.internal:5432/app"\n'
            'STRIPE_API_KEY="' + 'rk_' + 'live_' + '0123456789abcdef"\n'  # put together
            '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n'
        )
        py_masked, py_hits = self.py.mask(sample_text)
        rs_masked, rs_hits = self.rs.mask(sample_text)
        self.assertEqual(rs_masked, py_masked)
        strip = lambda hits: [{k: v for k, v in h.items() if k != 'rule_version'} for h in hits]  # noqa: E731
        self.assertEqual(strip(rs_hits), strip(py_hits))
        # Each names its own rule set, so a report says which scanner masked it (#109)
        self.assertEqual({h['rule_version'] for h in py_hits}, {secrets_scan.RULE_VERSION})
        self.assertEqual({h['rule_version'] for h in rs_hits}, {rust_bridge.RustScanner.rule_version})
        self.assertNotEqual(rust_bridge.RustScanner.rule_version, secrets_scan.RULE_VERSION)
        # Re-scanning masked text returns empty
        self.assertEqual(self.rs.scan(rs_masked), [])

    def both(self, texts):
        """(text, python mask, rust mask) for each text, through one call of the binary."""
        return [(t, self.py.mask(t), r) for t, r in zip(texts, self.rs.mask_batch(texts))]

    def assert_same(self, texts):
        for text, (pm, ph), (rm, rh) in self.both(texts):
            if (pm, [(h['type'], h['line'], h['fingerprint']) for h in ph]) != \
                    (rm, [(h['type'], h['line'], h['fingerprint']) for h in rh]):
                self.fail(f'the scanners differ on {text[:200]!r}')

    def test_the_same_hits_on_text_put_together_from_the_pieces_of_the_rules(self):
        # the pieces include the characters IGNORECASE folds (İ ı ſ K), Python's whitespace beyond ASCII, and JWTs
        # whose payloads are the JSON json.loads takes and refuses
        import random
        from toolkit.tests.test_secrets import FRAGMENTS
        pool = list(FRAGMENTS) + JWT_EDGE_CASES
        texts = []
        for seed in range(1500):
            rng = random.Random(seed)
            texts.append(''.join(rng.choice(pool) + rng.choice(['', ' ', '\u0085', '\u2028', '\x1c', '\u212a'])
                                 for _ in range(rng.randrange(1, 40))))
        self.assert_same(texts)

    def test_a_megabyte_of_the_shapes_that_were_slow_is_scanned_alike_within_the_time_limit(self):
        # TK-SEC-002 and #142, #171: the shapes on which a scanner looked at the same stretch again for every start
        import time
        from toolkit.tests.test_secrets import SLOW_SHAPES
        for name, unit in SLOW_SHAPES.items():
            text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
            with self.subTest(name):
                began = time.monotonic()
                hits = self.rs.scan(text)
                self.assertLess(time.monotonic() - began, secrets_scan.TIME_LIMIT)
                self.assertEqual([(h['type'], h['line'], h['fingerprint']) for h in hits],
                                 [(h['type'], h['line'], h['fingerprint']) for h in self.py.scan(text)])

    def test_the_inputs_v1_missed_are_masked_alike(self):
        # #109 and the review of 2026-12-07: what the Python scanner masks and maz-secrets v1 did not
        self.assert_same(['\u017fecret_x: \'abcdefghijklmn\'', '_postgres://user:hunter2pass@db\'', 'sk-proj-' + 'a' * 16,
                          '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END nothing\n-----BEGIN RSA PRIVATE KEY-----',
                          'PASSWORD = \'abcdefghijklmnop\u3000', 'API_KEY=\u2028"abcdefghijklmnop"', *JWT_EDGE_CASES])

    def test_v5_quoted_keys_whitespace_jwts_and_github_pat_match_python(self):
        import base64
        b64 = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip('=')  # noqa: E731
        ws_jwt = f'{b64(" { \"alg\": \"HS256\" } ")}.{b64("{ \"role\": \"service_role\" }")}.sig0123456789'
        pat = 'github_' + 'pat_' + '11ABCDEFG0123456789_' + 'abcdefghijklmnop'
        self.assert_same([
            '{"API_' + 'KEY": "' + 'my_secret_value_123"}',
            "{'DB_" + "PASSWORD': '" + "another_secret_456'}",
            f'auth={ws_jwt}',
            pat,
            'x' + pat,
        ])

    def test_v6_stripe_slack_bearer_and_camel_or_dashed_names_match_python(self):
        """#214: each new shape, the ones next to it that are not secrets, and the characters IGNORECASE folds."""
        value = 'Zq9' + 'xW4' + 'pL7' + 'mN2' + 'vB8' + 'cR5'  # put together: gitleaks reads this file
        stripe, slack = 'sk_' + 'live_' + value, 'xox' + 'b-' + '1234567890-' + value
        texts = [stripe, 'rk_' + 'test_' + value, 'x' + stripe, stripe + '!', 'sk_' + 'live_' + 'short', 'sk_' + 'live_...',
                 slack, 'xox' + 'q-' + value, 'xox' + 'b-' + 'short', 'axox' + 'b-' + value,
                 'Authorization: Bearer ' + value, '{"authorization":"bearer ' + value + '=="}', 'AUTHORIZATION=\tBearer\t' + value,
                 'Authorization: Bearer <token>', 'Authorization: Basic ' + value, 'xAuthorization: Bearer ' + value,
                 'authorızation: Bearer ' + value, 'Authorization: Bearer ' + 'ſ' * 20, 'Authorization: Bearer ' + value + '.ok',
                 f'apiKey: "{value}"', f'authToken = "{value}"', f'{{"x-api-key": "{value}"}}', f'--api-key="{value}"',
                 f'AUTH-TOKEN={value}', f'private-key: "{value}"', f'service-role_key: "{value}"', 'apiKey: process.env.X',
                 f'my-apiKey-name: "{value}"', f'-x-: "{value}"', f'a-b-c-SECRET={value}\n', f'é-secret: "{value}"',
                 f'accessToken: "{value}"', f'privateKey="{value}"', f'serviceRolekey: "{value}"',
                 'Authorization: Bearer ' + jwts.for_role('anon'), 'Authorization: Bearer ' + jwts.for_role('service_role'),
                 'Authorization: Bearer ' + jwts.for_role('anon') + '.x', 'authorization: bearer ' + 'ſ' * 8 + '.' + 'a' * 8 + '.' + 'b' * 10]
        self.assert_same(texts)

    def test_the_review_records_the_scanner_and_the_digest_of_the_binary_that_ran(self):
        # 〈定義：機密掃描與遮罩〉 報告: the condition for maz-secrets on the runtime path that the report can show
        digest = rust_bridge.file_sha256(self.rs.binary)
        self.assertEqual(self.rs.binary_sha256, digest)
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=self.rs, data_context='public_approved_sample')
        self.assertEqual(rec['secrets']['scanner'], {'name': 'maz-secrets', 'binary_sha256': digest})
        self.assertEqual(rec['secrets']['rule_version'], rust_bridge.RustScanner.rule_version)

    def test_a_binary_replaced_after_its_digest_was_taken_does_not_scan(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / 'maz-secrets'
            shutil.copy2(self.rs.binary, copy)
            scanner = rust_bridge.RustScanner(self.salt, binary=copy)
            self.assertEqual(scanner.scan('x = 1'), [])
            with open(copy, 'ab') as f:
                f.write(b'\0')  # another executable now than the one the report would name
            with self.assertRaisesRegex(secrets_scan.ScanFailed, 'no longer the one with digest sha256:'):
                scanner.scan('x = 1')

    def outcome(self, scanner, text):
        """What a scanner makes of text: the masked text and hits, or that the scan failed and why."""
        try:
            masked, hits = scanner.mask(text)
        except secrets_scan.ScanFailed as e:
            return 'failed', str(e)
        return masked, [(h['type'], h['line'], h['fingerprint']) for h in hits]

    def assert_same_outcome(self, payloads):
        for payload in payloads:
            text = f'key = {jwts.with_payload(payload)}'
            py, rs = self.outcome(self.py, text), self.outcome(self.rs, text)
            if py != rs:
                self.fail(f'the scanners differ on payload {payload[:120]!r}…{payload[-60:]!r}: {py[0]!r} / {rs[0]!r}')

    def test_a_jwt_nested_deeper_than_the_scanners_read_fails_both(self):
        # 〈定義：機密掃描與遮罩〉 規則與版本: past MAX_DEPTH neither scanner judges the token, on any Python version
        deep = secrets_scan.MAX_DEPTH
        read, too_deep = jwts.nested(deep), jwts.nested(deep + 1)  # the payload object is one level of its own
        self.assertEqual(self.outcome(self.py, f'key = {jwts.with_payload(read)}')[1][0][0],
                         'supabase_service_role_jwt')
        for payload in (too_deep, jwts.nested(deep + 1, b'{"k":', b'}'), jwts.nested(50_000), jwts.nested(200_000)):
            with self.subTest(size=len(payload)):
                self.assertEqual(self.outcome(self.py, f'key = {jwts.with_payload(payload)}'),
                                 ('failed', secrets_scan.TOO_DEEP))
        self.assert_same_outcome([read, too_deep, jwts.nested(50_000), jwts.nested(200_000)])
        with self.assertRaisesRegex(secrets_scan.ScanFailed, 'nested deeper than the scanner reads'):
            self.rs.mask_batch(['x = 1', f'key = {jwts.with_payload(too_deep)}'])
        # Through the review, with either scanner: the task carrying it is not sent (TK-SEC-002)
        for scanner in (self.py, self.rs):
            with self.subTest(scanner=scanner.scanner_name):
                inv = sample_inventory()
                inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
                inv['unresolved'] = [{'file': 'x.sql', 'line': 1, 'reason': f'leaked {jwts.with_payload(too_deep)}'}]
                adapter = adapters.Replay({DOCUMENTS: blocks(output())})
                rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=scanner,
                                          data_context='public_approved_sample')
                self.assertEqual(adapter.requests, [])
                self.assertEqual((rec['tasks'][0]['outcome'], rec['tasks'][0]['secrets']['sent']),
                                 ('secret_scan_failed', False))

    def test_the_integer_limit_of_this_python_is_the_limit_of_both(self):
        # 〈定義：機密掃描與遮罩〉 規則與版本: json.loads refuses an integer past sys.get_int_max_str_digits(), and
        # reading stops there in both scanners: maz-secrets gets the limit with each request (rule 16)
        deep = secrets_scan.MAX_DEPTH + 1
        long_int = b'{"role":"service_role","a":' + b'9' * 5000
        shallow = jwts.with_payload(long_int + b'}')
        nested_after = jwts.with_payload(long_int + b',"x":' + b'[' * deep + b']' * deep + b'}')
        before = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, before)
        for limit, want_shallow, want_nested in (
                (4300, 'left', 'left'),  # the integer is refused: not JSON, left alone, the nesting never read
                (10_000, 'judged', 'failed'),  # read past: a service-role key, and nesting too deep after it
                (0, 'judged', 'failed')):  # no limit at all
            sys.set_int_max_str_digits(limit)
            for token, want in ((shallow, want_shallow), (nested_after, want_nested)):
                with self.subTest(limit=limit, nested=token is nested_after):
                    py, rs = self.outcome(self.py, f'key = {token}'), self.outcome(self.rs, f'key = {token}')
                    self.assertEqual(rs, py)
                    got = 'failed' if py[0] == 'failed' else 'judged' if py[1] else 'left'
                    self.assertEqual(got, want)

    def test_where_the_reading_stops_both_scanners_agree(self):
        # The depth counts only where a value is read before the JSON stops being JSON: the two must agree on
        # every shape at the edge, objects and arrays, broken JSON, brackets inside strings, refused integers
        deep = secrets_scan.MAX_DEPTH
        fixed = [
            jwts.nested(deep - 1), jwts.nested(deep), jwts.nested(deep + 1), jwts.nested(deep, b'{"k":', b'}'),
            jwts.nested(deep + 1, b'{"k":', b'}'), jwts.nested(deep, b'[', b']', core=b'[]'),
            jwts.nested(deep, b'[', b']', core=b'[1]'),
            jwts.nested(deep, b'[', b']', core=b'[,]'), jwts.nested(deep, b'[', b']', core=b'[ ]'),
            jwts.nested(deep + 1, b'[', b']', core=b'x'),
            jwts.nested(deep + 1, b'[', b']')[:-5],  # broken past the depth
            b'{"role":"service_role","x":' + b'[' * (deep + 5),  # never closed
            b'{"role":"service_role","x":' + b'[' * deep + b'1,' + b'2',
            b'{"role":"service_role","x":"' + b'[' * (deep + 5) + b'"}',  # brackets inside a string
            b'{"role":"service_role","x":"\\\"' + b'[' * (deep + 5) + b'"}',
            b'{"role":"service_role","a":' + b'9' * 4301 + b',"x":' + b'[' * (deep + 1) + b']' * (deep + 1) + b'}',
            b'{"role":"service_role","a":' + b'9' * 4300 + b',"x":' + b'[' * (deep + 1) + b']' * (deep + 1) + b'}',
            b'{"role":"service_role","x":' + b'[' * (deep + 1) + b']' * (deep + 1) + b'} x',
            b'x' + jwts.nested(deep + 1), b'{"role":"service_role",' + b'"k":{' * (deep + 1),
        ]
        self.assert_same_outcome(fixed)

    def test_random_nesting_at_the_edge_agrees(self):
        import random
        payloads = []
        for seed in range(300):
            rng = random.Random(seed)
            opens, closes = [], []
            for _ in range(rng.randrange(secrets_scan.MAX_DEPTH - 4, secrets_scan.MAX_DEPTH + 4)):
                o, c = rng.choice([(b'[', b']'), (b'{"k":', b'}'), (b'[1,', b']'), (b'{"a":"[{","k":', b'}')])
                opens.append(o)
                closes.append(c)
            payload = (b'{"role":"service_role","x":' + b''.join(opens) + rng.choice([b'1', b'[]', b'{}', b'"s"', b'NaN'])
                       + b''.join(reversed(closes)) + b'}')
            if rng.random() < 0.5:  # break it somewhere: cut short, a stray character, a trailing comma
                at = rng.randrange(len(payload))
                payload = rng.choice([payload[:at], payload[:at] + b'x' + payload[at:], payload[:at] + b',' + payload[at:]])
            payloads.append(payload)
        self.assert_same_outcome(payloads)

    def test_rust_scanner_plugs_into_model_review(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        inv['unresolved'] = [{'file': 'x.sql', 'line': 1, 'reason': 'leaked sb_secret_RUSTBRIDGE0123456789'}]
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=self.rs, data_context='public_approved_sample')
        self.assertNotIn('sb_secret_RUSTBRIDGE0123456789', str(adapter.requests[0]))
        self.assertEqual(rec['tasks'][0]['secrets']['input_masked'], 1)


def scripted_run(m, adapter, review=None):
    """scan.run() on a scripted stack (toolkit/tests/scripted.py), never a real E1 one: the result must not depend on
    whether the machine running the test has Docker (#108). review replaces model_review.review for the run."""
    from unittest import mock
    from toolkit import scan
    from toolkit.tests import scripted
    prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])))
    if review is None:
        return scan.run(m, prepare=prepare, model=adapter).report
    with mock.patch.object(model_review, 'review', review):
        return scan.run(m, prepare=prepare, model=adapter).report


class WiredPipelineGovernanceTests(unittest.TestCase):
    """End-to-end tests that scan.run() enforces routing, cost ledger, and RustScanner."""

    def test_scan_run_blocks_restricted_route_and_records_governance(self):
        from toolkit import report
        from toolkit.tests.test_scan import manifest
        from toolkit.tests.test_model_review_path import recorded
        m = manifest('vulnerable')
        m['data_context'] = 'unknown'
        adapter = adapters.Replay(recorded())
        rep = scripted_run(m, adapter)
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(adapter.requests, [])
        self.assertEqual(rep['model_review']['governance']['route']['allowed'], False)
        self.assertTrue(all(t['coverage'] == 'blocked' for t in rep['model_review']['tasks']))

    def test_scan_run_masks_with_maz_secrets_and_records_cost_ledger(self):
        from toolkit import report
        from toolkit.tests.test_scan import manifest
        from toolkit.tests.test_model_review_path import recorded
        m = manifest('vulnerable')
        adapter = adapters.Replay(recorded())
        rep = scripted_run(m, adapter)
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['model_review']['governance']['route']['allowed'], True)
        self.assertEqual(rep['model_review']['governance']['cost_ledger']['max_cost_usd'], 0.0)
        self.assertEqual(len(adapter.requests), 5)
        # 〈定義：機密掃描與遮罩〉 送出前: a run masks with maz-secrets, not the built-in scanner
        self.assertEqual(rep['model_review']['secrets']['rule_version'], rust_bridge.RustScanner.rule_version)
        self.assertEqual(rep['model_review']['secrets']['scanner']['name'], 'maz-secrets')

    def test_partial_review_omitted_symbols_and_markdown_rendering(self):
        from toolkit import report
        from toolkit.tests.test_scan import manifest
        from toolkit.tests.test_model_review_path import recorded
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        # Plant one huge policy that cannot fit alongside the mandatory prefix so partial is guaranteed
        inv['facts'].append({
            'kind': 'policy', 'name': 'oversized_policy', 'table': 'public.documents',
            'permissive': True, 'command': 'select', 'roles': ['authenticated'],
            'using': 'X' * 3000, 'with_check': None,
            'source': {'file': 'supabase/migrations/20261031000002_document_policies.sql', 'line': 1},
            'method': 'sql-rls-v4', 'supported_version': 'postgresql-17',
        })
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        items = model_review.applicable(model_review.bundle(adapter)['checklist'], {'kind': 'database'})
        prefix_len = (len(model_review.bundle(adapter)['prompt'] + json.dumps(model_review.OUTPUT_SCHEMA))
                      + len(json.dumps(items, ensure_ascii=False))
                      + len(json.dumps(sorted(REQUIREMENTS), ensure_ascii=False)))
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, input_budget_limit=prefix_len + 1500, data_context='public_approved_sample')
        t = rec['tasks'][0]
        self.assertEqual(t['coverage'], 'partial')
        self.assertIn('oversized_policy', t['omitted_symbols'])

        # The same through a whole run: a budget that holds the mandatory prefix and little else makes every task
        # partial. The run itself then says it is partial (TK-MOD-006); the report is not edited by hand (#108).
        def tight(*args, **kwargs):
            t0 = next(t for t in model_review.review_tasks(args[0]) if t['id'] == DOCUMENTS)
            sl0 = model_review.slice_of(t0, args[0])
            fixed = model_review.request_size(
                args[3], model_review.request_for(t0, {**sl0, 'policies': []}, model_review.bundle(args[3]),
                                                  requirements=args[2]))
            kwargs['input_budget_limit'] = fixed + 100
            return review(*args, **kwargs)
        review = model_review.review
        rep = scripted_run(manifest('vulnerable'), adapters.Replay(recorded()), review=tight)
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['status'], 'partial')
        documents = next(t for t in rep['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertEqual(documents['coverage'], 'partial')
        self.assertIn('tenant members read documents', documents['omitted_symbols'])
        md = report.render_markdown(rep)
        self.assertIn('部分審查', md)
        self.assertIn('tenant members read documents', md)

    def test_split_sub_slices_are_all_dispatched_and_merged(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        # Add two medium policies (~900 chars each) so together they exceed budget, forcing a 2-part split
        for name in ('split_pol_a', 'split_pol_b'):
            inv['facts'].append({
                'kind': 'policy', 'name': name, 'table': 'public.documents',
                'permissive': True, 'command': 'select', 'roles': ['authenticated'],
                'using': 'Y' * 800, 'with_check': None,
                'source': {'file': 'supabase/migrations/20261031000002_document_policies.sql', 'line': 1},
                'method': 'sql-rls-v4', 'supported_version': 'postgresql-17',
            })
        from toolkit.tests.test_model_review_path import CANDIDATE, referenced_context
        adapter = adapters.Replay({DOCUMENTS: blocks(output([CANDIDATE]))})
        items = model_review.applicable(model_review.bundle(adapter)['checklist'], {'kind': 'database'})
        prefix_len = (len(model_review.bundle(adapter)['prompt'] + json.dumps(model_review.OUTPUT_SCHEMA))
                      + len(json.dumps(items, ensure_ascii=False))
                      + len(json.dumps(sorted(REQUIREMENTS), ensure_ascii=False))
                      + referenced_context(inv))  # #230: the tables the policies read are in every part
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, input_budget_limit=prefix_len + 2200, data_context='public_approved_sample')
        self.assertGreaterEqual(len(adapter.requests), 2)
        self.assertEqual(rec['tasks'][0]['coverage'], 'full')
        parts = rec['tasks'][0]['parts']
        digests = [p['input_digest'] for p in parts]
        self.assertEqual(len(set(digests)), len(adapter.requests))
        self.assertEqual([c['input_digest'] for c in rec['candidates']], digests)
        self.assertEqual([c['part'] for c in rec['candidates']], list(range(1, len(parts) + 1)))

        from unittest import mock
        from toolkit import budget
        for allowed_index in (0, 1):
            with self.subTest(allowed_index=allowed_index):
                ledger = budget.CostLedger(0)
                reserve = ledger.reserve
                def only_one(job, cost, **kwargs):
                    if job.startswith('probe:') or job.endswith(f'part{allowed_index + 1}'):  # the probe, then one part
                        return reserve(job, cost, **kwargs)
                    return False, 'budget exhausted'
                with mock.patch.object(ledger, 'reserve', side_effect=only_one):
                    mixed = model_review.review(inv, files(), REQUIREMENTS, adapter, ledger=ledger,
                                                input_budget_limit=prefix_len + 2200,
                                                data_context='public_approved_sample')
                task = mixed['tasks'][0]
                self.assertTrue(task['secrets']['sent'])
                self.assertEqual(task['coverage'], 'blocked')
                self.assertNotIn(task['task_id'], mixed['secrets']['not_sent'])
                self.assertEqual([p['sent'] for p in task['parts']], [i == allowed_index for i in range(len(parts))])
                self.assertEqual(mixed['candidates'][0]['input_digest'], parts[allowed_index]['input_digest'])

    def test_cli_model_flag_refuses_unknown_model(self):
        import io
        from toolkit import scan_cli
        err = io.StringIO()
        code = scan_cli.main(['--manifest', 'nonexistent.json', '--out', '/tmp/x', '--model', 'no-such-model'], io.StringIO(), err)
        self.assertEqual(code, scan_cli.EXIT_REFUSED)
        self.assertIn('not in toolkit/model-registry.json', err.getvalue())

    def test_maz_secrets_rejects_malformed_surrogate_and_unknown_op(self):
        # P0-B: malformed surrogate pair must exit 2 cleanly (no debug panic), and unknown op must exit 2 (fail-closed)
        import subprocess
        binary = rust_bridge.find_binary('maz-secrets')
        self.assertIsNotNone(binary)
        for label, payload in (
            ('malformed-surrogate', '{"op":"mask","salt_hex":"00","text":"\\uD800\\u0041"}'),
            ('unknown-op', '{"op":"bogus","salt_hex":"00","text":"hello"}'),
        ):
            with self.subTest(label=label):
                proc = subprocess.run([str(binary)], input=payload, text=True, capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertNotIn('panicked', proc.stderr)


if __name__ == '__main__':
    unittest.main()
