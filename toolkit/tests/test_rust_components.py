"""Cross-language parity and integration tests for Rust components (ADR-0002, ADR-0003)."""
import base64
import json
import unittest
from pathlib import Path

from toolkit import adapters, model_review, rust_bridge, secrets_scan
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, blocks, files, output, sample_inventory

SAMPLES = Path(__file__).resolve().parents[2] / 'samples' / 'object-authz'


def _jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()  # noqa: E731
    return f'{enc({"alg": "HS256", "typ": "JWT"})}.{enc({"iss": "supabase", "role": role})}.{"s" * 43}'


class RustSecretsParityTests(unittest.TestCase):
    """`rust/maz-secrets` against Python `secrets_scan.Scanner` on inputs both handle alike.

    The two are NOT on par in general (#109): each misses secrets the other masks, so a run never picks the Rust
    scanner on its own (test_secrets.TheRunMasksWithTheBuiltInScanner). Their rule versions differ for that
    reason, and these tests only pin what is shared."""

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
            f'f="{_jwt("service_role")}"\n'
            f'pub="{_jwt("anon")}"\n'
            'db="postgresql://postgres:hunter2-password@db.internal:5432/app"\n'
            'STRIPE_API_KEY="rk_live_0123456789abcdef"\n'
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

    def test_rust_scanner_plugs_into_model_review(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        inv['unresolved'] = [{'file': 'x.sql', 'line': 1, 'reason': 'leaked sb_secret_RUSTBRIDGE0123456789'}]
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=self.rs, data_context='public_approved_sample')
        self.assertNotIn('sb_secret_RUSTBRIDGE0123456789', str(adapter.requests[0]))
        self.assertEqual(rec['tasks'][0]['secrets']['input_masked'], 1)


class RustExtractTests(unittest.TestCase):
    def test_extracts_tables_rls_and_policies_matching_python_extractor(self):
        if rust_bridge.find_binary('maz-extract') is None:
            self.skipTest('maz-extract binary not built')
        from toolkit import extract
        for version in ('vulnerable', 'patched', 'legit'):
            with self.subTest(version=version):
                rs_out = rust_bridge.run_extract(SAMPLES / version)
                py_out = extract.extract_facts(extract.read_migrations(SAMPLES / version))
                self.assertEqual(rs_out['rule'], py_out['rule'])
                self.assertEqual(rs_out['facts'], py_out['facts'])
                self.assertEqual(rs_out['unresolved'], py_out['unresolved'])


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

    def test_scan_run_uses_the_built_in_scanner_and_records_cost_ledger(self):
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
        # The built-in scanner, whether or not a maz-secrets binary is on this machine (#109)
        self.assertEqual(rep['model_review']['secrets']['rule_version'], secrets_scan.RULE_VERSION)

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
            'method': 'sql-rls-v1', 'supported_version': 'postgresql-17',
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
            kwargs['input_budget_limit'] = prefix_len + 300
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
                'method': 'sql-rls-v1', 'supported_version': 'postgresql-17',
            })
        from toolkit.tests.test_model_review_path import CANDIDATE
        adapter = adapters.Replay({DOCUMENTS: blocks(output([CANDIDATE]))})
        items = model_review.applicable(model_review.bundle(adapter)['checklist'], {'kind': 'database'})
        prefix_len = (len(model_review.bundle(adapter)['prompt'] + json.dumps(model_review.OUTPUT_SCHEMA))
                      + len(json.dumps(items, ensure_ascii=False))
                      + len(json.dumps(sorted(REQUIREMENTS), ensure_ascii=False)))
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

    def test_relay_process_can_be_constructed_and_closed(self):
        if rust_bridge.find_binary('maz-relay') is None:
            self.skipTest('maz-relay binary not built')
        import socket
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        relay = rust_bridge.RelayProcess(f'127.0.0.1:{port}', '127.0.0.1:1')
        try:
            self.assertIsNone(relay.proc.poll())
        finally:
            relay.close()
        self.assertIsNotNone(relay.proc.poll())

    def test_cli_model_flag_refuses_unknown_model_and_rustc_is_pinned(self):
        import io
        from toolkit import e1, scan
        err = io.StringIO()
        code = scan.main(['--manifest', 'nonexistent.json', '--out', '/tmp/x', '--model', 'no-such-model'], io.StringIO(), err)
        self.assertEqual(code, scan.EXIT_REFUSED)
        self.assertIn('not in toolkit/model-registry.json', err.getvalue())
        matrix = e1.load_matrix()
        self.assertEqual(matrix['tools']['rustc']['version'], '1.93.1')
        self.assertTrue(matrix['tools']['rustc']['binary_sha256'])


if __name__ == '__main__':
    unittest.main()
