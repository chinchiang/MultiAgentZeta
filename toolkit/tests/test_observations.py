"""Observation records (〈定義：觀測紀錄〉; TK-RUN-010, TK-DAT-007), on a stack that answers from a script.

What a run sees beyond its plan is recorded and nothing more: no test is added, no request is sent to it, and
the report lists it as not verified. Expected results come from the spec, not from the code.
"""
import copy
import unittest

from toolkit import environment, report, scan, transport
from toolkit.tests import scripted
from toolkit.tests.test_scan import manifest
from toolkit.tests.test_scripted_run import cases, one_case, run

API = 'http://scripted.test'


def observed(location, status=302, case='READ-other-tenant'):
    rep, by_id, _ = run(one_case(case), scripted.World(attempt=(status, None), location=location))
    return rep, by_id[case]


class WhereAResponsePointed(unittest.TestCase):
    """〈定義：觀測紀錄〉 來源: the location as the report keeps it."""

    def test_a_place_on_the_stacks_own_origin_is_its_path(self):
        for location in ('/rest/v1/documents/export', API + '/rest/v1/documents/export', 'rest/v1/documents/export'):
            with self.subTest(location=location):
                self.assertEqual(environment.pointed_to(location, API), '/rest/v1/documents/export')

    def test_a_place_elsewhere_keeps_its_origin(self):
        self.assertEqual(environment.pointed_to('https://Other.Example:8443/a/b', API), 'https://other.example:8443/a/b')
        self.assertEqual(environment.pointed_to('http://scripted.test:81/a', API), 'http://scripted.test:81/a')
        self.assertEqual(environment.pointed_to('//other.example/a', API), None)  # no scheme: not a place it can name

    def test_the_query_the_fragment_and_credentials_are_left_out(self):
        got = environment.pointed_to('https://user:pw@other.example/cb?token=SECRET#frag', API)
        self.assertEqual(got, 'https://other.example/cb')
        self.assertEqual(environment.pointed_to('/rest/v1/x?apikey=SECRET', API), '/rest/v1/x')

    def test_what_is_no_http_url_is_nothing(self):
        for location in (None, '', '   ', 7, 'javascript:alert(1)', 'file:///etc/passwd', 'http://[bad', 'http://h:99999/'):
            with self.subTest(location=location):
                self.assertIsNone(environment.pointed_to(location, API))

    def test_the_text_is_bounded_and_printable(self):
        got = environment.pointed_to('/a\x1b[31m/' + 'b' * 1000, API)
        self.assertEqual(len(got), environment.LOCATION_LENGTH)
        self.assertNotIn('\x1b', got)

    def test_a_reply_is_its_bytes_with_its_location(self):
        reply = transport.Reply(b'[]', '/next')
        self.assertEqual((reply, reply.location, transport.Reply(b'').location), (b'[]', '/next', None))


class AnObservationOnlyRecords(unittest.TestCase):
    """TK-RUN-010: a new observation adds no test, no execution and no request."""

    def test_a_route_under_an_endpoint_of_the_scope_is_in_scope_and_unverified(self):
        rep, record = observed('/rest/v1/documents/export?format=csv')
        (o,) = rep['observations']
        self.assertEqual((o['kind'], o['subject'], o['scope'], o['disposition']),
                         ('route', '/rest/v1/documents/export', 'in_scope', 'unverified'))
        actor = [ev for ev in record['evidence'] if ev['channel'] == 'actor'][-1]
        self.assertEqual(actor['response']['location'], '/rest/v1/documents/export')
        self.assertIn({'execution_id': record['id'], 'evidence_id': actor['id'], 'channel': 'actor'}, o['sources'])
        self.assertTrue(o['reason'])

    def test_a_route_outside_the_scope_is_held(self):
        for location in ('/admin', '/rest/v1/secrets', '/rest/v1/documents-archive', 'https://elsewhere.example/rest/v1/documents/x'):
            with self.subTest(location=location):
                rep, _ = observed(location)
                (o,) = rep['observations']
                self.assertEqual((o['scope'], o['disposition']), ('out_of_scope', 'held'))

    def test_an_endpoint_the_scope_already_lists_is_no_new_observation(self):
        for location in ('/rest/v1/documents', '/rest/v1/documents/', API + '/rest/v1/announcements?x=1'):
            with self.subTest(location=location):
                rep, record = observed(location)
                self.assertEqual(rep['observations'], [])
                self.assertTrue(any('location' in ev.get('response', {}) for ev in record['evidence']))

    def test_no_location_is_no_observation_and_no_key(self):
        rep, record = observed(None)
        self.assertEqual(rep['observations'], [])
        self.assertFalse(any('location' in ev.get('response', {}) for ev in record['evidence']))

    def test_the_plan_and_the_executions_stay_as_they_were(self):
        m = manifest('vulnerable')
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, None)))
        plain = scan.run(copy.deepcopy(m), prepare=prepare).report
        world = scripted.World(attempt=(403, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world)
        seen = scan.run(copy.deepcopy(m), prepare=prepare).report
        self.assertEqual(report.validate(seen), [])
        self.assertEqual(len(seen['execution_records']), len(m['tests']))
        self.assertEqual([(e['test_id'], e['result']) for e in seen['execution_records']],
                         [(e['test_id'], e['result']) for e in plain['execution_records']])
        same = lambda c: {k: v for k, v in c.items() if k not in ('run_id', 'created_at')}  # noqa: E731
        self.assertEqual(same(seen['coverage']), same(plain['coverage']))
        self.assertEqual(seen['status'], plain['status'])
        self.assertEqual(len(seen['observations']), 1)  # one place, however many responses pointed there
        self.assertGreater(len(seen['observations'][0]['sources']), 1)

    def test_nothing_is_sent_to_the_place_observed(self):
        world = scripted.World(attempt=(302, None), location='https://elsewhere.example/steal')
        run(one_case('READ-other-tenant'), world)
        urls = [url for _, url, _, _ in world.http_calls]
        self.assertTrue(urls)
        self.assertTrue(all(url.startswith(API + '/') for url in urls), urls)
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        run(one_case('READ-other-tenant'), world)
        self.assertFalse([url for _, url, _, _ in world.http_calls if 'export' in url])

    def test_a_redirect_still_does_not_pass_the_case(self):
        _, record = observed('/rest/v1/documents/export')
        self.assertNotEqual(record['result'], 'passed')

    def test_an_observation_is_no_threat_and_no_code_fact(self):
        rep, _ = observed('/rest/v1/documents/export')
        text = repr(rep['threats']) + repr(rep.get('inventory'))
        self.assertNotIn('/rest/v1/documents/export', text)

    def test_two_places_are_two_observations(self):
        m = cases(('READ-other-tenant', 'A', {}), ('READ-same-tenant', 'B', {}))
        rep, _, _ = run(m, scripted.World(attempt=(302, None), location='/rest/v1/documents/export'))
        self.assertEqual(len(rep['observations']), 1)
        self.assertEqual({s['execution_id'] for s in rep['observations'][0]['sources']},
                         {e['id'] for e in rep['execution_records']})


class TheReportListsThemAsNotVerified(unittest.TestCase):
    def setUp(self):
        self.rep, _ = observed('/rest/v1/documents/export')
        self.held, _ = observed('https://elsewhere.example/x')

    def test_the_unverified_list_names_what_was_seen_where_and_why(self):
        text = report.render_markdown(self.rep)
        section = text.split('## 未驗證清單（新觀測）', 1)[1].split('\n## ', 1)[0]
        o = self.rep['observations'][0]
        for part in ('/rest/v1/documents/export', '在核准範圍內', '未驗證', o['sources'][0]['execution_id'], o['sources'][0]['evidence_id'], '行為者'):
            self.assertIn(part, section)
        for word in ('已涵蓋', '通過'):
            self.assertNotIn(word, section.replace('不代表已涵蓋或安全', ''))

    def test_a_held_observation_is_shown_as_held(self):
        section = report.render_markdown(self.held).split('## 未驗證清單（新觀測）', 1)[1].split('\n## ', 1)[0]
        self.assertIn('不在核准範圍內', section)
        self.assertIn('保留證據並阻擋擴張', section)

    def test_a_run_without_observations_says_so(self):
        rep, _ = observed(None)
        self.assertIn('沒有觀測到', report.render_markdown(rep).split('## 未驗證清單（新觀測）', 1)[1])

    def test_a_report_must_carry_the_list(self):
        doc = copy.deepcopy(self.rep)
        del doc['observations']
        self.assertTrue(report.validate(doc))

    def test_an_observation_cannot_be_dropped_while_its_evidence_stays(self):
        doc = copy.deepcopy(self.rep)
        doc['observations'] = []
        self.assertTrue(any('no observation records it' in p for p in report.validate(doc)))

    def test_an_observation_needs_evidence_that_shows_it(self):
        doc = copy.deepcopy(self.rep)
        doc['observations'][0]['subject'] = '/rest/v1/documents/other'
        self.assertTrue(any('does not show it' in p for p in report.validate(doc)))

    def test_the_disposition_follows_the_scope(self):
        for doc, wrong in ((self.rep, 'held'), (self.held, 'unverified')):
            doc = copy.deepcopy(doc)
            doc['observations'][0]['disposition'] = wrong
            self.assertTrue(report.validate(doc))

    def test_an_observation_cannot_be_listed_twice(self):
        doc = copy.deepcopy(self.rep)
        doc['observations'].append(copy.deepcopy(doc['observations'][0]))
        self.assertTrue(any('listed twice' in p for p in report.validate(doc)))


if __name__ == '__main__':
    unittest.main()
