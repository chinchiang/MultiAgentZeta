"""Tests for input budget, content priority, partial review, and atomic cost ledger (#17, #18)."""
import threading
import unittest

from toolkit import budget


class InputBudgetTests(unittest.TestCase):
    """TK-REV-006, TK-REV-007, TK-REV-008, TK-REV-009."""

    def test_budget_too_small_for_mandatory_prefix_is_blocked(self):
        sections = {
            'instructions_and_schema': 'A' * 50,
            'checklist': 'B' * 50,
            'requirements': 'C' * 50,
            'entry_code': 'D' * 10,
        }
        res = budget.assemble_slices(sections, budget=100)
        self.assertEqual(res['status'], 'blocked')
        self.assertEqual(res['slices'], [])

    def test_oversized_slice_splits_deterministically_and_repeats_header(self):
        sections = {
            'instructions_and_schema': 'I' * 20,
            'checklist': 'C' * 20,
            'requirements': 'R' * 20,
            'entry_code': 'E' * 20,
            'auth_helpers': 'A' * 20,
            'data_access_code': [{'symbol': 'fn_a', 'content': '1' * 40}, {'symbol': 'fn_b', 'content': '2' * 40}],
        }
        res = budget.assemble_slices(sections, budget=150)
        self.assertEqual(res['status'], 'split')
        self.assertEqual(len(res['slices']), 2)
        for sl in res['slices']:
            self.assertEqual(sl['instructions_and_schema'][0]['content'], 'I' * 20)
            self.assertEqual(sl['entry_code'][0]['content'], 'E' * 20)

    def test_unfit_symbol_is_omitted_and_disclosed_as_partial(self):
        sections = {
            'instructions_and_schema': 'I' * 20,
            'checklist': 'C' * 20,
            'requirements': 'R' * 20,
            'data_access_code': [{'symbol': 'huge_fn', 'content': 'X' * 200}, {'symbol': 'small_fn', 'content': 'Y' * 10}],
        }
        res = budget.assemble_slices(sections, budget=100)
        self.assertEqual(res['status'], 'partial')
        self.assertEqual(res['omitted_symbols'], ['huge_fn'])
        self.assertEqual(res['slices'][0]['data_access_code'][0]['symbol'], 'small_fn')


class CostLedgerTests(unittest.TestCase):
    """TK-BUD-001, TK-BUD-002, TK-BUD-004."""

    def test_over_budget_concurrent_retry_fallback_and_uncertain_settlement(self):
        ledger = budget.CostLedger(1.0, strict=True)
        # Strict mode rejects providers that cannot cap per-call cost (TK-BUD-002)
        ok, _ = ledger.reserve('uncapped', 0.1, provider_supports_cap=False)
        self.assertFalse(ok)

        # Concurrent reservations cannot exceed 1.0
        results = []
        lock = threading.Lock()

        def worker(i):
            res, _ = ledger.reserve(f'job-{i}', 0.4)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(results), 2)  # 2 * 0.4 = 0.8 <= 1.0; third would be 1.2

        # Uncertain settlement keeps 0.4 locked; retry/fallback cannot use it
        ledger.settle('job-0', uncertain=True)
        snap = ledger.snapshot()
        self.assertAlmostEqual(snap['uncertain_usd'], 0.4)
        self.assertAlmostEqual(snap['available_usd'], 0.2)
        ok_retry, _ = ledger.reserve('retry-0', 0.3)
        self.assertFalse(ok_retry)

    def test_strict_zero_and_uncertain_reservations(self):
        ledger = budget.CostLedger(0)
        self.assertFalse(ledger.reserve('tiny', 1e-13)[0])
        for value in (float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                budget.CostLedger(value)
            self.assertFalse(ledger.reserve('invalid', value)[0])
        ledger = budget.CostLedger(1)
        self.assertTrue(ledger.reserve('job', 0.5)[0])
        ledger.settle('job', uncertain=True)
        self.assertFalse(ledger.reserve('job', 0.25)[0])
        self.assertEqual(ledger.snapshot()['uncertain_usd'], 0.5)

    def test_model_cannot_extend_limits(self):
        res = budget.reject_model_limit_extension({'max_requests': 9999, 'max_duration_seconds': 99999})
        self.assertFalse(res['accepted'])
        self.assertIn('TK-BUD-004', res['reason'])


if __name__ == '__main__':
    unittest.main()
