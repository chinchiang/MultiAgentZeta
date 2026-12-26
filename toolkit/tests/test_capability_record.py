"""The capability verification record of the control zone (TK-MOD-011, #149): a probe that succeeded is kept,
and a run within the validity period does not probe again. No test here needs Docker or a provider."""
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from toolkit import adapters, capability_record, model_registry, model_review, report, scan, scan_cli
from toolkit.tests import scripted
from toolkit.tests.test_model_review_path import REQUIREMENTS, TABLES, files, recorded, sample_inventory
from toolkit.tests.test_scripted_run import passing_read

SALT, OTHER_SALT = b's' * 32, b't' * 32
NOW = '2026-12-06T12:00:00Z'
ENTRY = {'id': 'm', 'model_id': 'model-1', 'endpoint': 'https://provider.example/m', 'adapter_version': 'a-v1'}


def later(hours):
    return (datetime(2026, 12, 6, 12, tzinfo=timezone.utc) + timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')


class Workspace(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.source = self.work / 'source'
        self.source.mkdir()
        self.path = self.work / 'control' / 'capability.json'

    def store(self, salt=SALT, path=None):
        return capability_record.Store(path or self.path, salt, self.source)


class TheCredentialTag(unittest.TestCase):
    def test_it_is_not_the_credential_and_differs_by_credential_and_by_salt(self):
        tag = capability_record.credential_tag(SALT, 'key-one')
        self.assertRegex(tag, r'^[0-9a-f]{64}$')
        self.assertNotIn('key-one', tag)
        self.assertEqual(tag, capability_record.credential_tag(SALT, 'key-one'))
        self.assertNotEqual(tag, capability_record.credential_tag(SALT, 'key-two'))
        self.assertNotEqual(tag, capability_record.credential_tag(OTHER_SALT, 'key-one'))

    def test_no_credential_has_no_tag(self):
        for nothing in ('', None, b''):
            self.assertIsNone(capability_record.credential_tag(SALT, nothing))

    def test_the_gemini_adapter_tags_its_key_and_an_adapter_without_one_has_no_tag(self):
        keyed = adapters.GeminiAdapter(api_key='key-one')
        self.assertEqual(keyed.credential_tag(SALT), capability_record.credential_tag(SALT, 'key-one'))
        self.assertIsNone(adapters.GeminiAdapter(api_key='').credential_tag(SALT))
        store = capability_record.Store('unused', SALT, 'unused')
        self.assertEqual(store.tag(keyed), keyed.credential_tag(SALT))
        self.assertIsNone(store.tag(adapters.Replay({})))


class TheRecord(Workspace):
    def test_a_verification_written_is_read_back_for_the_same_entry_and_credential_only(self):
        store = self.store()
        self.assertIsNone(store.verified_at(ENTRY, 'tag-1'))
        self.assertIsNone(store.problem)
        self.assertIsNone(store.record(ENTRY, 'tag-1', NOW))
        self.assertEqual(self.store().verified_at(ENTRY, 'tag-1'), NOW)
        self.assertIsNone(self.store().verified_at(ENTRY, 'tag-2'))
        for name in capability_record.IDENTITY:
            with self.subTest(name=name):
                self.assertIsNone(self.store().verified_at({**ENTRY, name: 'another'}, 'tag-1'))

    def test_a_later_verification_replaces_the_earlier_one_and_others_are_kept(self):
        store = self.store()
        store.record(ENTRY, 'tag-1', NOW)
        store.record({**ENTRY, 'id': 'other'}, 'tag-1', NOW)
        store.record(ENTRY, 'tag-1', later(30))
        doc = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(doc['schema'], capability_record.SCHEMA)
        self.assertEqual(len(doc['verifications']), 2)
        self.assertEqual(store.verified_at(ENTRY, 'tag-1'), later(30))
        self.assertEqual(store.verified_at({**ENTRY, 'id': 'other'}, 'tag-1'), NOW)

    def test_verified_at_compares_parsed_timestamps_not_lexicographical_strings(self):
        self.path.parent.mkdir()
        earlier = '2026-12-08T10:00:00Z'
        later_subsec = '2026-12-08T10:00:00.500000Z'  # '.' < 'Z' lexicographically, but chronologically later
        later_offset = '2026-12-08T18:00:01+08:00'    # 10:00:01Z
        self.path.write_text(json.dumps({'schema': capability_record.SCHEMA, 'verifications': [
            {**ENTRY, 'credential': 'tag-1', 'verified_at': earlier},
            {**ENTRY, 'credential': 'tag-1', 'verified_at': later_subsec},
        ]}), encoding='utf-8')
        self.assertEqual(self.store().verified_at(ENTRY, 'tag-1'), later_subsec)
        self.path.write_text(json.dumps({'schema': capability_record.SCHEMA, 'verifications': [
            {**ENTRY, 'credential': 'tag-1', 'verified_at': later_subsec},
            {**ENTRY, 'credential': 'tag-1', 'verified_at': later_offset},
        ]}), encoding='utf-8')
        self.assertEqual(self.store().verified_at(ENTRY, 'tag-1'), later_offset)

    def test_the_file_holds_the_tag_and_never_the_credential(self):
        store = self.store()
        adapter = adapters.GeminiAdapter(api_key='the-secret-key')
        store.record(ENTRY, store.tag(adapter), NOW)
        self.assertNotIn('the-secret-key', self.path.read_text(encoding='utf-8'))

    def test_a_file_that_is_not_the_record_is_no_verification_and_is_not_written_over(self):
        self.path.parent.mkdir()
        for text in ('not json', '[]', '{}', json.dumps({'schema': 'another', 'verifications': []}),
                     json.dumps({'schema': capability_record.SCHEMA, 'verifications': {}})):
            with self.subTest(text=text):
                self.path.write_text(text, encoding='utf-8')
                store = self.store()
                self.assertIsNone(store.verified_at(ENTRY, 'tag-1'))
                self.assertTrue(store.problem)
                self.assertTrue(store.record(ENTRY, 'tag-1', NOW))
                self.assertEqual(self.path.read_text(encoding='utf-8'), text)

    def test_an_item_that_lacks_a_field_is_not_a_verification(self):
        self.path.parent.mkdir()
        whole = {**ENTRY, 'credential': 'tag-1', 'verified_at': NOW}
        for name in whole:
            for value in (None, '', 7):
                with self.subTest(name=name, value=value):
                    self.path.write_text(json.dumps({'schema': capability_record.SCHEMA,
                                                     'verifications': [{**whole, name: value}, 'text', None]}), encoding='utf-8')
                    store = self.store()
                    self.assertIsNone(store.verified_at(ENTRY, 'tag-1'))
                    self.assertIsNone(store.problem)

    def test_writing_keeps_every_other_item_as_it_is_whole_or_not(self):
        # only the verification of the same entry and credential is replaced; what is not whole is not this run's
        self.path.parent.mkdir()
        lacking = {**ENTRY, 'id': 'another', 'credential': 'tag-9'}  # no verified_at
        earlier = {**ENTRY, 'credential': 'tag-1', 'verified_at': '2026-11-01T00:00:00Z'}
        items = [lacking, 'text', None, {**earlier, 'verified_at': 7}, earlier]
        self.path.write_text(json.dumps({'schema': capability_record.SCHEMA, 'verifications': items}), encoding='utf-8')
        self.assertIsNone(self.store().record(ENTRY, 'tag-1', NOW))
        written = json.loads(self.path.read_text(encoding='utf-8'))['verifications']
        self.assertEqual(written, [lacking, 'text', None, {**earlier, 'verified_at': 7}, {**earlier, 'verified_at': NOW}])

    def test_a_record_inside_the_source_under_test_is_neither_read_nor_written(self):
        inside = self.source / 'capability.json'
        inside.write_text(json.dumps({'schema': capability_record.SCHEMA,
                                      'verifications': [{**ENTRY, 'credential': 'tag-1', 'verified_at': NOW}]}), encoding='utf-8')
        before = inside.read_text(encoding='utf-8')
        store = self.store(path=inside)
        self.assertIsNone(store.verified_at(ENTRY, 'tag-1'))
        self.assertIn('inside the sample source', store.problem)
        self.assertIn('inside the sample source', store.record(ENTRY, 'tag-1', later(1)))
        self.assertEqual(inside.read_text(encoding='utf-8'), before)

    def test_a_record_that_cannot_be_written_says_why_and_raises_nothing(self):
        blocker = self.work / 'file'
        blocker.write_text('x', encoding='utf-8')
        self.assertIn('cannot be written', self.store(path=blocker / 'capability.json').record(ENTRY, 'tag-1', NOW))

    def test_without_a_tag_nothing_is_read_as_verified_and_nothing_is_written(self):
        store = self.store()
        store.record(ENTRY, 'tag-1', NOW)
        self.assertIsNone(store.verified_at(ENTRY, None))
        self.assertEqual(store.record(ENTRY, None, NOW), 'no credential tag')


class Keyed(adapters.Replay):
    """Recorded responses behind an adapter that has a credential and counts its probes."""

    def __init__(self, responses, key='key-one', probe_says=None):
        super().__init__(responses)
        self.key, self.probes, self.probe_says = key, 0, probe_says

    def credential_tag(self, salt):
        return capability_record.credential_tag(salt, self.key)

    def probe(self):
        self.probes += 1
        return {**super().probe(), **(self.probe_says or {})}


class TheReviewKeepsWhatItsProbeFound(Workspace):
    def review(self, now=NOW, store=..., **adapter_options):
        adapter = Keyed(recorded(), **adapter_options)
        rec = model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter, data_context='public_approved_sample',
                                  now=now, verifications=self.store() if store is ... else store)
        return rec['governance']['registry_check'], adapter, rec

    def test_a_time_given_in_another_zone_is_written_as_the_utc_time_it_is(self):
        from datetime import datetime, timedelta, timezone
        taipei = datetime(2026, 12, 8, 10, 0, tzinfo=timezone(timedelta(hours=8)))
        check, _, _ = self.review(now=taipei)
        self.assertEqual(check['verification_record'], 'written')
        written = json.loads(self.path.read_text(encoding='utf-8'))['verifications'][0]['verified_at']
        self.assertEqual(written, '2026-12-08T02:00:00Z')  # not 10:00 with a Z after it

    def test_a_time_given_as_text_in_another_zone_or_without_one_is_written_as_utc_too(self):
        from datetime import datetime
        for now in ('2026-12-08T10:00:00+08:00', '2026-12-08T02:00:00Z', datetime(2026, 12, 8, 2, 0)):  # #179
            with self.subTest(now=now):
                self.path.unlink(missing_ok=True)
                check, _, _ = self.review(now=now)
                self.assertEqual(check['verification_record'], 'written')
                written = json.loads(self.path.read_text(encoding='utf-8'))['verifications'][0]['verified_at']
                self.assertEqual(written, '2026-12-08T02:00:00Z')

    def test_a_probe_that_succeeds_is_written_and_the_next_run_within_the_period_does_not_probe(self):
        check, adapter, rec = self.review()
        self.assertEqual((adapter.probes, check['probed'], check['verification']), (1, True, 'missing'))
        self.assertEqual((check['verification_source'], check['verification_record']), ('registry', 'written'))
        self.assertEqual(len(adapter.requests), len(TABLES))
        for hours in (0, 1, 24):
            with self.subTest(hours=hours):
                check, adapter, rec = self.review(now=later(hours))
                self.assertEqual((adapter.probes, check['probed'], check['verification']), (0, False, 'fresh'))
                self.assertEqual((check['verification_source'], check['verification_record']), ('control_zone', 'used'))
                self.assertEqual(len(adapter.requests), len(TABLES))
                self.assertEqual({t['coverage'] for t in rec['tasks']}, {'full'})

    def test_a_verification_past_its_period_or_dated_in_the_future_is_probed_again_and_replaced(self):
        self.review()
        check, adapter, _ = self.review(now=later(25))
        self.assertEqual((adapter.probes, check['verification'], check['verification_source']), (1, 'expired', 'control_zone'))
        self.assertEqual(check['verification_record'], 'written')
        self.assertEqual(self.store().verified_at(model_registry.find_model(model_registry.load_registry(), 'replay-v1'),
                                                  capability_record.credential_tag(SALT, 'key-one')), later(25))
        check, adapter, _ = self.review(now=later(20))  # five hours before the verification just written
        self.assertEqual((adapter.probes, check['verification']), (1, 'in_future'))

    def test_another_credential_or_another_salt_is_not_verified_by_this_record(self):
        self.review()
        check, adapter, _ = self.review(key='key-two')
        self.assertEqual((adapter.probes, check['verification'], check['verification_record']), (1, 'missing', 'written'))
        check, adapter, _ = self.review(store=self.store(salt=OTHER_SALT))
        self.assertEqual((adapter.probes, check['verification']), (1, 'missing'))
        check, adapter, _ = self.review()  # and the first credential's verification is still there
        self.assertEqual((adapter.probes, check['verification_record']), (0, 'used'))

    def test_a_probe_that_fails_writes_nothing(self):
        for says in ({'account_available': False}, {'model_exists': None}, {'structured_output': False}):
            with self.subTest(says=says):
                check, adapter, rec = self.review(probe_says=says)
                self.assertEqual((adapter.probes, adapter.requests), (1, []))
                self.assertEqual(check['verification_record'], 'unchanged')
                self.assertFalse(self.path.exists())
                self.assertEqual({t['coverage'] for t in rec['tasks']}, {'blocked'})

    def test_a_record_that_cannot_be_read_is_probed_and_the_report_says_why_and_it_is_left_as_it_was(self):
        self.path.parent.mkdir()
        self.path.write_text('not json', encoding='utf-8')
        check, adapter, rec = self.review()
        self.assertEqual((adapter.probes, len(adapter.requests)), (1, len(TABLES)))
        self.assertIn('not written:', check['verification_record'])
        self.assertIn('cannot be read', check['verification_record'])
        self.assertEqual(self.path.read_text(encoding='utf-8'), 'not json')

    def test_a_record_nested_too_deeply_is_unreadable_and_the_run_still_reports(self):
        # deeper than Python 3.14 reads on its stack: before transport.loads_bounded it raised RecursionError, no report
        nested = '[' * 100000 + ']' * 100000
        self.path.parent.mkdir()
        self.path.write_text(nested, encoding='utf-8')
        check, adapter, rec = self.review()
        self.assertEqual((adapter.probes, len(adapter.requests)), (1, len(TABLES)))
        self.assertIn('not written:', check['verification_record'])
        self.assertIn('cannot be read', check['verification_record'])
        self.assertEqual(self.path.read_text(encoding='utf-8'), nested)

    def test_a_record_that_is_there_but_cannot_be_reached_is_unreadable_and_not_written_over(self):
        # 〈定義：JSON 檔的巢狀上限〉: there but cannot be opened is unreadable, not "no record"; Path.exists() said
        # False for a record whose directory cannot be searched, and the record would have been written over
        import os
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        self.review()
        kept = self.path.read_bytes()
        os.chmod(self.path.parent, 0o600)  # readable, not searchable
        try:
            check, adapter, _ = self.review(now=later(1))
        finally:
            os.chmod(self.path.parent, 0o700)
        self.assertEqual(adapter.probes, 1)
        self.assertIn('cannot be read', check['verification_record'])
        self.assertEqual(self.path.read_bytes(), kept)

    def test_a_record_without_read_permission_is_named_once_with_why(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        self.review()
        os.chmod(self.path, 0)
        self.addCleanup(os.chmod, self.path, 0o644)
        check, _, _ = self.review(now=later(1))
        self.assertIn(f'{self.path} cannot be read: Permission denied', check['verification_record'])
        self.assertEqual(check['verification_record'].count(str(self.path)), 1, check['verification_record'])

    def test_an_unreadable_record_is_reported_when_the_probe_fails_too(self):
        self.path.parent.mkdir()
        self.path.write_text('not json', encoding='utf-8')
        check, _, _ = self.review(probe_says={'account_available': False})
        self.assertIn('unreadable:', check['verification_record'])

    def test_a_record_that_cannot_be_written_does_not_stop_the_tasks(self):
        blocker = self.work / 'file'
        blocker.write_text('x', encoding='utf-8')
        check, adapter, rec = self.review(store=self.store(path=blocker / 'capability.json'))
        self.assertIn('not written:', check['verification_record'])
        self.assertEqual(len(adapter.requests), len(TABLES))
        self.assertEqual({t['coverage'] for t in rec['tasks']}, {'full'})

    def test_an_adapter_without_a_credential_uses_no_record(self):
        adapter = adapters.Replay(recorded())
        rec = model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter, data_context='public_approved_sample',
                                  now=NOW, verifications=self.store())
        self.assertEqual(rec['governance']['registry_check']['verification_record'], 'no credential')
        self.assertFalse(self.path.exists())

    def test_without_a_record_the_check_says_nothing_of_one(self):
        check, adapter, _ = self.review(store=None)
        self.assertEqual(adapter.probes, 1)
        self.assertNotIn('verification_record', check)
        self.assertEqual(check['verification_source'], 'registry')

    def test_a_kept_verification_does_not_stand_in_for_the_route(self):
        self.review()
        adapter = Keyed(recorded())
        rec = model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter, data_context='unknown',
                                  now=later(1), verifications=self.store())
        self.assertEqual((adapter.probes, adapter.requests), (0, []))
        self.assertTrue(all(t['detail'].startswith('route blocked') for t in rec['tasks']))


class TheCommandLine(Workspace):
    PROBE_REPLY = {'modelVersion': 'gemini-3-flash-preview', 'candidates': [{'content': {'parts': [{'text': '{"ok": true}'}]}, 'finishReason': 'STOP'}],
                   'usageMetadata': {'promptTokenCount': 9, 'candidatesTokenCount': 4, 'totalTokenCount': 13}}
    REVIEW_REPLY = {'modelVersion': 'gemini-3-flash-preview', 'usageMetadata': {'promptTokenCount': 11, 'candidatesTokenCount': 4, 'totalTokenCount': 15},
                    'promptFeedback': {'blockReason': 'SAFETY'}}

    def run_cli(self, name, *more, key='test-only', change=None):
        m, world = passing_read()
        m['limits'].update(model_providers=['google-gemini'], max_cost_usd=1,
                           network_allowlist=['127.0.0.1', 'generativelanguage.googleapis.com'])
        if change:
            change(m)
        manifest = self.work / f'{name}.json'
        manifest.write_text(json.dumps(m), encoding='utf-8')
        prepare, _ = scripted.prepare_with(world)
        sent = []

        def reply(req, timeout):
            probe = json.loads(req.data) == adapters.GeminiAdapter(api_key='k').probe_payload()
            sent.append('probe' if probe else 'review')
            return io.BytesIO(json.dumps(self.PROBE_REPLY if probe else self.REVIEW_REPLY).encode())
        err = io.StringIO()
        with mock.patch.dict('os.environ', GEMINI_API_KEY=key), mock.patch('toolkit.transport.exchange', side_effect=reply):
            code = scan_cli.main(['--manifest', str(manifest), '--out', str(self.work / name), *more], io.StringIO(), err,
                             prepare=prepare)
        report_file = self.work / name / 'report.json'
        return code, sent, json.loads(report_file.read_text()) if report_file.exists() else None, err.getvalue()

    def test_the_second_run_with_the_record_sends_no_probe_and_its_report_says_where_the_verification_is_from(self):
        flags = ('--model', 'gemini-flash', '--capability-record', str(self.path))
        code, sent, doc, _ = self.run_cli('first', *flags)
        self.assertEqual((code, sent.count('probe')), (0, 1))
        self.assertEqual(report.validate(doc), [])
        check = doc['model_review']['governance']['registry_check']
        self.assertEqual((check['probed'], check['verification_record']), (True, 'written'))
        self.assertNotIn('test-only', self.path.read_text(encoding='utf-8'))
        code, again, doc, _ = self.run_cli('second', *flags)
        self.assertEqual((code, again.count('probe'), again.count('review')), (0, 0, sent.count('review')))
        self.assertEqual(report.validate(doc), [])
        check = doc['model_review']['governance']['registry_check']
        self.assertEqual((check['probed'], check['verification'], check['verification_source'], check['verification_record']),
                         (False, 'fresh', 'control_zone', 'used'))
        code, third, doc, _ = self.run_cli('third', *flags, key='another-key')
        self.assertEqual(third.count('probe'), 1)

    def test_without_the_flag_every_run_probes_and_nothing_is_written(self):
        for name in ('first', 'second'):
            code, sent, doc, _ = self.run_cli(name, '--model', 'gemini-flash')
            self.assertEqual((code, sent.count('probe')), (0, 1))
            self.assertNotIn('verification_record', doc['model_review']['governance']['registry_check'])
        self.assertFalse(self.path.exists())

    def test_a_record_inside_the_source_under_test_is_refused_before_anything_runs(self):
        m, _ = passing_read()
        inside = Path(m['target']['project']) / 'capability.json'
        code, sent, doc, err = self.run_cli('inside', '--model', 'gemini-flash', '--capability-record', str(inside))
        self.assertEqual((code, sent, doc), (2, [], None))
        self.assertIn('inside the sample source', err)
        self.assertFalse(inside.exists())

    def test_a_scan_manifest_without_a_project_is_blocked_with_a_report_and_the_record_is_not_touched(self):
        # TK-SCP-002: what the ScanManifest lacks, preflight says in a report; as without the flag
        for name, change in (('no project', lambda m: m['target'].pop('project')),
                             ('empty project', lambda m: m['target'].update(project='  ')),
                             ('no target', lambda m: m.pop('target'))):
            with self.subTest(name):
                out = name.replace(' ', '-')
                code, sent, doc, err = self.run_cli(out, '--model', 'gemini-flash', '--capability-record', str(self.path),
                                                    change=change)
                self.assertEqual((code, sent), (0, []), err)
                self.assertEqual(doc['status'], 'blocked')
                self.assertEqual(report.validate(doc), [])
                self.assertFalse(self.path.exists())

    def test_the_flag_without_a_model_is_refused(self):
        code, sent, doc, err = self.run_cli('no-model', '--capability-record', str(self.path))
        self.assertEqual((code, sent, doc), (2, [], None))
        self.assertIn('--capability-record is only used with --model', err)


if __name__ == '__main__':
    unittest.main()
