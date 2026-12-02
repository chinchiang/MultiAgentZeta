"""Tests that observations never flow back to the execution zone or unmasked to a model (#33; TK-IDN-007)."""
import unittest

from toolkit import adapters, model_review, sandbox, secrets_scan
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, blocks, files, output, sample_inventory


class ObservationIsolationTests(unittest.TestCase):
    """TK-IDN-007: execution zone cannot read observer credentials/results; model inputs are masked."""

    def test_build_sandbox_flags_pass_no_observer_credentials_or_host_network(self):
        limit = {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024, 'seconds': 60}
        flags = sandbox._flags('/tmp/proj', 'maz-sbx-test', limit)
        joined = ' '.join(flags)
        self.assertIn('--network none', joined)
        self.assertIn('--cap-drop ALL', joined)
        self.assertIn('readonly', joined)
        self.assertNotIn('observer', joined.lower())
        self.assertNotIn('pgpassword', joined.lower())

    def test_observation_text_in_slice_is_masked_before_reaching_model(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        inv['unresolved'] = [{'file': 'obs.sql', 'line': 1, 'reason': 'row leaked sb_secret_OBSSECRET0123456789'}]
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('obs-salt-0123456789'), data_context='public_approved_sample')
        sent = str(adapter.requests[0])
        self.assertNotIn('sb_secret_OBSSECRET0123456789', sent)
        self.assertIn('<SECRET:supabase_secret:fp=', sent)
        self.assertEqual(rec['tasks'][0]['secrets']['input_masked'], 1)


if __name__ == '__main__':
    unittest.main()
