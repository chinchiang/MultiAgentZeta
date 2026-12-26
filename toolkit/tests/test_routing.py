"""Tests for data routing, provider allowlist, and prompt cache rules (#16; TK-RTE-001..005, TK-MOD-007, TK-REV-010)."""
import copy
import unittest

from toolkit import model_registry, routing


class DataRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reg = model_registry.load_registry()
        cls.local = model_registry.find_model(reg, 'local-vllm')
        cls.gemini = model_registry.find_model(reg, 'gemini-flash')
        cls.anthropic = model_registry.find_model(reg, 'anthropic-sonnet')

    def test_four_data_contexts_route_as_specified(self):
        # TK-RTE-002: public_approved_sample, internal_allow_external, restricted, unknown
        self.assertTrue(routing.decide_route('public_approved_sample', self.gemini)['allowed'])
        self.assertTrue(routing.decide_route('internal_allow_external', self.anthropic)['allowed'])
        self.assertFalse(routing.decide_route('restricted', self.anthropic)['allowed'])
        self.assertTrue(routing.decide_route('restricted', self.local)['allowed'])
        self.assertFalse(routing.decide_route('unknown', self.local)['allowed'])
        self.assertFalse(routing.decide_route('unknown', self.gemini)['allowed'])

    def test_local_failure_never_falls_back_to_external_for_restricted_data(self):
        # TK-RTE-001, TK-MOD-007
        dec = routing.decide_route('restricted', self.anthropic, is_fallback=True, from_local=True)
        self.assertFalse(dec['allowed'])
        self.assertIn('TK-RTE-001', dec['reason'])

    def test_routing_covers_all_data_types_and_masking_does_not_allow_external(self):
        # TK-RTE-003
        for dtype in ('logs', 'cache', 'error_tracking', 'embedding'):
            dec = routing.decide_route('restricted', self.anthropic, data_type=dtype, masked=True)
            self.assertFalse(dec['allowed'], dtype)
        self.assertFalse(routing.decide_route('public_approved_sample', self.gemini, data_type='other')['allowed'])

    def test_legal_isolation_conservative_default(self):
        # TK-RTE-004
        self.assertFalse(routing.decide_route('public_approved_sample', self.gemini, legal_isolation=True)['allowed'])
        local_dec = routing.decide_route('public_approved_sample', self.local, legal_isolation=True)
        self.assertTrue(local_dec['allowed'])
        self.assertFalse(local_dec['cache_enabled'])

    def test_allowlist_and_origin_exclusion_apply_to_all_models(self):
        # TK-RTE-005
        allowlist = {'providers': ['anthropic'], 'excluded_origins': ['excluded-origin']}
        self.assertFalse(routing.decide_route('public_approved_sample', self.local, allowlist=allowlist)['allowed'])
        bad_origin = {**copy.deepcopy(self.anthropic), 'provider_origin': 'excluded-origin'}
        self.assertFalse(routing.decide_route('public_approved_sample', bad_origin, allowlist=allowlist)['allowed'])

    def test_prompt_cache_undisclosed_or_forced_blocks_restricted_data(self):
        # TK-REV-010
        undisclosed = copy.deepcopy(self.local)
        undisclosed['prompt_cache']['disclosed'] = False
        self.assertFalse(routing.decide_route('restricted', undisclosed)['allowed'])

        forced_cache_local = copy.deepcopy(self.local)
        forced_cache_local['prompt_cache'].update(enabled_by_default=True, can_disable=False)
        self.assertFalse(routing.decide_route('restricted', forced_cache_local)['allowed'])

    def test_network_allowlist_enforces_endpoint_host_on_external_models(self):
        # P0-C (TK-RTE-005): external endpoint host must be in allowlist['hosts']; local:// stand-in is unaffected
        blocked = routing.decide_route(
            'public_approved_sample', self.gemini,
            allowlist={'providers': ['google-gemini'], 'hosts': ['127.0.0.1']},
        )
        self.assertFalse(blocked['allowed'])
        self.assertIn('network_allowlist', blocked['reason'])
        allowed = routing.decide_route(
            'public_approved_sample', self.gemini,
            allowlist={'providers': ['google-gemini'], 'hosts': ['127.0.0.1', 'generativelanguage.googleapis.com']},
        )
        self.assertTrue(allowed['allowed'])
        local_replay = {**copy.deepcopy(self.local), 'endpoint': 'local://replay'}
        local_ok = routing.decide_route(
            'public_approved_sample', local_replay,
            allowlist={'providers': [local_replay['provider']], 'hosts': ['127.0.0.1']},
        )
        self.assertTrue(local_ok['allowed'])

    def test_network_allowlist_enforces_scheme_and_rejects_userinfo(self):
        allow = {'providers': ['google-gemini'], 'hosts': ['generativelanguage.googleapis.com', '127.0.0.1']}
        for bad_url in (
            'file://generativelanguage.googleapis.com/etc/passwd',
            'http://generativelanguage.googleapis.com/v1/models',
            'https://user:pass@generativelanguage.googleapis.com/v1/models',
            'ftp://generativelanguage.googleapis.com/v1/models',
        ):
            with self.subTest(url=bad_url):
                entry = {**copy.deepcopy(self.gemini), 'endpoint': bad_url}
                res = routing.decide_route('public_approved_sample', entry, allowlist=allow)
                self.assertFalse(res['allowed'])
                self.assertIn('TK-RTE-005', res['reason'])
        loopback_http = {**copy.deepcopy(self.gemini), 'endpoint': 'http://127.0.0.1:8080/v1'}
        self.assertTrue(routing.decide_route('public_approved_sample', loopback_http, allowlist=allow)['allowed'])


if __name__ == '__main__':
    unittest.main()
