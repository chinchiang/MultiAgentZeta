"""Tests that observations never flow back to the execution zone or to a model (#33, #151; TK-IDN-007)."""
import json
import unittest

from toolkit import adapters, model_review, report, sandbox, scan, secrets_scan
from toolkit.tests import scripted
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, TABLES, blocks, files, output, recorded, sample_inventory
from toolkit.tests.test_scripted_run import cases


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

    def test_a_secret_in_what_is_sent_is_masked_before_reaching_the_model(self):
        # This is the masking of secrets (TK-SEC-004). An observation is a count and digests, which no secret
        # rule matches: that none of it is sent at all is TheReviewIsSentNothingOfTheObserver's to show.
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        inv['unresolved'] = [{'file': 'obs.sql', 'line': 1, 'reason': 'row leaked sb_secret_OBSSECRET0123456789'}]
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('obs-salt-0123456789'), data_context='public_approved_sample')
        sent = str(adapter.requests[0])
        self.assertNotIn('sb_secret_OBSSECRET0123456789', sent)
        self.assertIn('<SECRET:supabase_secret:fp=', sent)
        self.assertEqual(rec['tasks'][0]['secrets']['input_masked'], 1)


def strings(tree):
    """Every text and number in a tree of dicts and lists, as text."""
    if isinstance(tree, dict):
        return [s for value in tree.values() for s in strings(value)]
    if isinstance(tree, (list, tuple)):
        return [s for value in tree for s in strings(value)]
    return [] if tree is None or isinstance(tree, bool) else [str(tree)]


def found_in(requests, contents):
    """The contents that appear anywhere in what was sent, keys and values alike."""
    sent = json.dumps(requests, ensure_ascii=False, default=str)
    return sorted(c for c in contents if c in sent)


class Watching(adapters.Replay):
    """Recorded responses behind an adapter that notes how many reads the observer had made at each request."""

    def __init__(self, responses, world):
        super().__init__(responses)
        self.world, self.observer_reads = world, []

    def review(self, request):
        self.observer_reads.append(len(self.world.exec_calls))
        return super().review(request)


class TheReviewIsSentNothingOfTheObserver(unittest.TestCase):
    """TK-IDN-007, 〈定義：模型審查的最小路徑〉 送出的內容: what the observer read, the records of the cases and the
    credentials of the test identities are no input of the review, masked or not."""
    ROW_DIGEST, OTHER_DIGEST = 'obsrowdigest7c1e55aa90', 'obsrowdigest02bd41f6c3'

    def run_scan(self, **options):
        world = scripted.World(attempt=(403, []), rows={
            'MARK-A-ALICE-PRIVATE': ('alice', 'tenant-a', 'f', self.ROW_DIGEST),
            'MARK-B-BOB-PRIVATE': ('bob', 'tenant-b', 'f', self.OTHER_DIGEST)})
        adapter = Watching(recorded(), world)
        prepare, _ = scripted.prepare_with(world)
        rep = scan.run(cases(('READ-other-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {})), prepare=prepare,
                       model=adapter, **options).report
        self.assertEqual(report.validate(rep), [])
        return rep, adapter, world

    def of_the_observer(self, rep, world):
        """What only the observer's channel and the test identities hold in this run."""
        observed = [e['observation'] for r in rep['execution_records'] for e in r['evidence'] if e['channel'] == 'observer']
        self.assertTrue(observed)
        contents = {s for o in observed for name, value in o.items() if name != 'template' for s in strings(value)
                    if len(s) >= 16}  # the digests; a count such as "2" is in any text
        self.assertTrue(contents)
        contents |= {self.ROW_DIGEST, self.OTHER_DIGEST, 'tenant-b',  # what the observer's queries answered
                     scripted.OBSERVER_PASSWORD, scripted.OBSERVER_ROLE}
        contents |= {f'token-{name}' for name in scripted.EMAILS}  # the sessions of the test identities
        contents |= {r['id'] for r in rep['execution_records']} | {e['id'] for r in rep['execution_records'] for e in r['evidence']}
        return contents

    # TK-ARC-002, TK-ARC-003: credentials and observer evidence stay outside model requests.
    # TK-IDN-007
    def test_no_request_holds_anything_the_observer_read_or_any_credential_of_the_run(self):
        rep, adapter, world = self.run_scan()
        self.assertEqual({r['result'] for r in rep['execution_records']}, {'passed'})
        self.assertEqual(len(adapter.requests), len(TABLES))
        self.assertTrue(all(reads > 0 for reads in adapter.observer_reads), adapter.observer_reads)  # observed first
        self.assertEqual(adapter.observer_reads, [len(world.exec_calls)] * len(TABLES))  # every case was over
        self.assertEqual(found_in(adapter.requests, self.of_the_observer(rep, world)), [])

    def test_the_same_check_finds_an_observation_that_is_put_into_a_request(self):
        rep, adapter, world = self.run_scan()
        contents = self.of_the_observer(rep, world)
        observation = next(e['observation'] for r in rep['execution_records'] for e in r['evidence'] if e['channel'] == 'observer')
        for planted in ({**adapter.requests[0], 'slice': {'observation': observation}},
                        {**adapter.requests[0], 'prompt': f'the row is {self.ROW_DIGEST}'},
                        {**adapter.requests[0], scripted.OBSERVER_PASSWORD: 1}):
            with self.subTest(planted=sorted(planted)):
                self.assertTrue(found_in([*adapter.requests[1:], planted], contents))

    def test_the_review_takes_no_record_of_the_run_as_input(self):
        # what review() is given by the run: the inventory of the code, the files and the requirements in scope
        import inspect
        names = set(inspect.signature(model_review.review).parameters)
        self.assertEqual(names & {'records', 'executions', 'observations', 'evidence', 'environment', 'env'}, set())

    def test_when_the_secret_scan_fails_no_request_is_sent_in_the_run(self):
        class Failing(secrets_scan.Scanner):
            def scan(self, text):
                raise secrets_scan.ScanFailed('the scanner is broken')

        rep, adapter, _ = self.run_scan(scanner=Failing(b'x' * 32))
        self.assertEqual(adapter.requests, [])
        self.assertTrue(rep['model_review']['tasks'])
        self.assertEqual({t['secrets']['sent'] for t in rep['model_review']['tasks']}, {False})


class NothingObservedGoesBackToTheStack(unittest.TestCase):
    """TK-IDN-007: an observation goes to the judge and the report. Nothing of it is in a request to the
    application under test, or in a later query of the observer, which the application's database receives."""
    ROW_DIGEST, OTHER_DIGEST = 'obsrowdigest4f0a91c2d7', 'obsrowdigest8e63b05a1c'

    def run_scan(self):
        world = scripted.World(attempt=(403, []), rows={
            'MARK-A-ALICE-PRIVATE': ('alice', 'tenant-a', 'f', self.ROW_DIGEST),
            'MARK-B-BOB-PRIVATE': ('bob', 'tenant-b', 'f', self.OTHER_DIGEST)})
        prepare, _ = scripted.prepare_with(world)
        rep = scan.run(cases(('READ-other-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {}),
                             ('READ-other-tenant', 'R3', {})), prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual([r['result'] for r in rep['execution_records']], ['passed'] * 3)
        return rep, world

    def observed(self, rep):
        """What the observer's channel brought into the run: the digests in the report, and what its queries
        answered (the digests of the rows; the other row's tenant is in no request of the plan)."""
        observations = [e['observation'] for r in rep['execution_records'] for e in r['evidence'] if e['channel'] == 'observer']
        self.assertGreaterEqual(len(observations), 6)  # before and after each of three cases
        digests = {s for o in observations for name, value in o.items() if name != 'template' for s in strings(value)
                   if len(s) >= 16}
        self.assertTrue(digests)
        return digests | {self.ROW_DIGEST, self.OTHER_DIGEST}

    def to_the_stack(self, world):
        """Everything the run sent to the stack: each HTTP request whole, and each command run in a container."""
        self.assertTrue(world.http_calls and world.exec_calls)
        return [list(call) for call in world.http_calls] + [list(call) for call in world.exec_calls]

    def test_no_request_and_no_later_observer_query_holds_anything_that_was_observed(self):
        rep, world = self.run_scan()
        self.assertEqual(found_in(self.to_the_stack(world), self.observed(rep)), [])

    def test_the_observers_password_is_in_no_request_and_in_no_command_line(self):
        rep, world = self.run_scan()
        self.assertEqual(found_in(self.to_the_stack(world), {scripted.OBSERVER_PASSWORD}), [])

    def test_requests_were_made_after_observations_so_there_was_something_to_send_back(self):
        # the order of the run: observe, attempt, observe, for each case; the second case's request comes after
        # the first case's observations
        rep, world = self.run_scan()
        attempts = [e for r in rep['execution_records'] for e in r['evidence']]
        first_observation = next(i for i, e in enumerate(attempts) if e['channel'] == 'observer')
        self.assertTrue(any(e['channel'] == 'actor' for e in attempts[first_observation + 1:]))
        self.assertGreater(len([c for c in world.http_calls if '/rest/v1/' in c[1]]), 3)

    def test_the_same_check_finds_an_observation_put_into_a_request_or_a_query(self):
        rep, world = self.run_scan()
        observed, sent = self.observed(rep), self.to_the_stack(world)
        for planted in (['GET', f'http://scripted.test/rest/v1/documents?digest=eq.{self.ROW_DIGEST}', {}, None],
                        ['GET', 'http://scripted.test/rest/v1/documents', {'X-State': self.OTHER_DIGEST}, None],
                        ['POST', 'http://scripted.test/rest/v1/documents', {}, json.dumps({'seen': sorted(observed)[0]})],
                        ['supabase_db_scripted', ['psql', '-c', f"select '{self.ROW_DIGEST}'"]]):
            with self.subTest(planted=planted[:2]):
                self.assertTrue(found_in([*sent, planted], observed))


if __name__ == '__main__':
    unittest.main()
