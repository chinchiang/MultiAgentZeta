"""Secret scanning and masking before anything goes to a model (#15; 〈定義：機密掃描與遮罩〉, TK-SEC-001 to
TK-SEC-006, TK-SEC-010, TK-SEC-011). The model is the replayed one of test_model_review_path; the secrets are
planted in a copy of the sample. Expected values are written from the requirements."""
import copy
import json
import shutil
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from toolkit import adapters, e1, journal, model_review, report, scan, secrets_scan
from toolkit.tests import jwts
from toolkit.tests.test_model_review import SAMPLES
from toolkit.tests.test_model_review_path import CANDIDATE, DOCUMENTS, POLICIES, blocks, output, recorded
from toolkit.tests.test_scan import manifest


jwt = jwts.for_role


IN_SOURCE = 'sb_secret_PLANTEDinSOURCE0123456789'
IN_CONFIG = 'planted-config-jwt-secret-0123456789'
IN_ARTIFACT = 'sb_secret_PLANTEDinARTIFACT0123456'
IN_MAP = 'sb_secret_PLANTEDinSOURCEMAP012345'
SERVICE_JWT, ANON_JWT = jwt('service_role'), jwt('anon')
PUBLISHABLE = 'sb_publishable_PLANTEDpublic0123456789'
IN_OUTPUT = 'sb_secret_ECHOEDbyTHEmodel0123456789'
PLANTED = (IN_SOURCE, IN_CONFIG, IN_ARTIFACT, IN_MAP, SERVICE_JWT, IN_OUTPUT)
SCANNER = secrets_scan.Scanner('test-salt')


def made(*parts):
    """A synthetic secret put together from its parts: no secret is written out in this file (gitleaks reads it, and
    the repository's push protection would refuse it)."""
    return ''.join(parts)


def planted_project(test):
    """A copy of the vulnerable sample with a secret in a policy (source, and so in a slice), in the Supabase
    configuration, and in what a browser would download: a bundle and its source map."""
    root = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, root, True)
    project = root / 'project'
    shutil.copytree(SAMPLES / 'vulnerable', project)
    with open(project / POLICIES, 'a', encoding='utf-8') as f:
        f.write(f'\ncreate policy "service callers read documents" on public.documents\n  for select to authenticated\n'
                f"  using (current_setting('request.headers', true) = '{IN_SOURCE}');\n")
    with open(project / 'supabase/config.toml', 'a', encoding='utf-8') as f:
        f.write(f'\n[auth]\njwt_secret = "{IN_CONFIG}"\n')
    chunks = project / '.next/static/chunks'
    chunks.mkdir(parents=True)
    (chunks / 'main.js').write_text(
        f'const a="{IN_ARTIFACT}";\nconst legacy="{SERVICE_JWT}";\nconst pub="{PUBLISHABLE}";const anon="{ANON_JWT}";\n')
    (chunks / 'main.js.map').write_text(json.dumps({'sourcesContent': [f'createClient(url, "{IN_MAP}")']}))
    (project / '.env.local').write_text(f'NEXT_PUBLIC_SUPABASE_KEY="{PUBLISHABLE}"\n')
    return project


def ready_stack():
    """A `prepare` of a scripted stack that is ready. A run needs one to reach its review: a run blocked at its
    environment sends nothing to a model (#186), and the sample's own recipe does not pin a planted project."""
    from toolkit.tests import scripted
    return scripted.prepare_with(scripted.World(attempt=(403, [])))[0]


def run_planted(test, responses=None, scanner=None, **options):
    project = planted_project(test)
    m = manifest('vulnerable')
    m['target'] = {'project': str(project), 'source_digest': e1.source_digest(project)}
    adapter = adapters.Replay(responses if responses is not None else recorded())
    result = scan.run(m, model=adapter, scanner=scanner, **{'prepare': ready_stack(), **options})
    return result, adapter, project


def everything(value):
    return json.dumps(value, ensure_ascii=False)


class OfflineScan(unittest.TestCase):
    """TK-SEC-010, TK-SEC-011: local files are evidence of detection, never of public access."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name)

    def scan(self):
        import io
        from toolkit.tools import scan_secrets
        out, err = io.StringIO(), io.StringIO()
        code = scan_secrets.main([str(self.project)], out, err)
        self.assertNotIn(IN_SOURCE, out.getvalue() + err.getvalue())
        return code, json.loads(out.getvalue())

    def test_paths_indicate_candidates_only(self):
        expected = {'.next/static/a.js': 'potentially_exposed', 'public/app.js': 'potentially_exposed',
                    '.next/server/page.js': 'unverified', 'private/a.map': 'unverified', 'src/a.js': 'unverified'}
        for name in expected:
            path = self.project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(IN_SOURCE)
        code, record = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual({f['file']: f['exposure'] for f in record['findings']}, expected)
        for finding in record['findings']:
            self.assertEqual(finding['frontend'], finding['exposure'] == 'potentially_exposed')

    def test_symlink_is_reported_without_reading_its_target(self):
        (self.project / 'clean').write_text('ordinary text')
        (self.project / 'link').symlink_to('missing')
        code, result = self.scan()
        self.assertEqual(code, 2)
        self.assertEqual(result['not_scanned'], [{'file': 'link', 'reason': 'not a regular file'}])

    def test_empty_clean_and_partial_are_distinct(self):
        self.assertEqual(self.scan()[0], 2)
        (self.project / 'readme').write_text('ordinary text')
        self.assertEqual(self.scan()[0], 0)
        (self.project / IN_SOURCE).write_bytes(b'\xff')
        code, record = self.scan()
        self.assertEqual(code, 2)
        self.assertFalse(record['complete'])
        self.assertTrue(record['not_scanned'])


class TheScanner(unittest.TestCase):
    def test_a_placeholder_names_the_type_and_a_fingerprint_and_not_the_value(self):
        # TK-SEC-003
        masked, hits = SCANNER.mask(f'key = "{IN_SOURCE}"')
        self.assertRegex(masked, r'^key = "<SECRET:supabase_secret:fp=[0-9a-f]{16}>"$')
        self.assertNotIn(IN_SOURCE, masked)
        self.assertNotIn(IN_SOURCE, everything(hits))
        self.assertEqual((hits[0]['type'], hits[0]['line'], hits[0]['rule_version']), ('supabase_secret', 1, 'secret-rules-v6'))

    def test_the_fingerprint_is_stable_for_a_project_and_depends_on_its_salt(self):
        # TK-SEC-005: a hash keyed with the project's salt
        once, again = SCANNER.scan(IN_SOURCE)[0]['fingerprint'], secrets_scan.Scanner('test-salt').scan(f'x {IN_SOURCE} y')[0]['fingerprint']
        self.assertEqual(once, again)
        self.assertNotEqual(once, secrets_scan.Scanner('another-project').scan(IN_SOURCE)[0]['fingerprint'])
        self.assertNotEqual(once, SCANNER.scan(IN_ARTIFACT)[0]['fingerprint'])

    def test_both_formats_of_the_supabase_secret_key_are_found_and_the_public_ones_are_not(self):
        # TK-SEC-011 驗收
        self.assertEqual([h['type'] for h in SCANNER.scan(f'{IN_ARTIFACT}\n{SERVICE_JWT}')],
                         ['supabase_secret', 'supabase_service_role_jwt'])
        self.assertEqual(SCANNER.scan(f'{PUBLISHABLE} {ANON_JWT}'), [])

    def test_other_kinds_are_typed(self):
        text = ('db = "postgresql://postgres:hunter2-password@db.internal:5432/app"\n'
                'STRIPE_API_KEY = "' + made('rk_', 'live_', '0123456789abcdef') + '"\n'
                '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n')
        masked, hits = SCANNER.mask(text)
        self.assertEqual([(h['type'], h['line']) for h in hits],
                         [('connection_password', 1), ('stripe_key', 2), ('private_key', 3)])  # a Stripe key by v6 (#214)
        for value in ('hunter2-password', made('rk_', 'live_', '0123456789abcdef'), 'MIIEow'):
            self.assertNotIn(value, masked)
        self.assertIn('postgresql://postgres:<SECRET:connection_password:', masked)  # what is no secret stays

    def test_unquoted_env_style_secrets_are_masked_without_matching_placeholders_or_vars(self):
        text = ('DATABASE_PASSWORD=my_unquoted_secret_12345\n'
                'SUPABASE_SERVICE_ROLE_KEY = another-unquoted-secret-99 # inline comment\n'
                'API_KEY=$FROM_ENV_VAR_NAME_LONG\n'
                'JWT_SECRET=${INTERPOLATED_SECRET_VALUE}\n'
                'PASSWD=short\n')
        masked, hits = SCANNER.mask(text)
        self.assertEqual([(h['type'], h['line']) for h in hits],
                         [('assigned_secret_unquoted', 1), ('assigned_secret_unquoted', 2)])
        self.assertNotIn('my_unquoted_secret_12345', masked)
        self.assertNotIn('another-unquoted-secret-99', masked)
        self.assertIn('# inline comment', masked)
        self.assertIn('$FROM_ENV_VAR_NAME_LONG', masked)
        self.assertIn('${INTERPOLATED_SECRET_VALUE}', masked)
        self.assertEqual(SCANNER.scan(masked), [])

    def test_masked_text_scans_clean_and_masking_again_changes_nothing(self):
        masked, _ = SCANNER.mask(f'{IN_SOURCE} {SERVICE_JWT}')
        self.assertEqual(SCANNER.scan(masked), [])
        self.assertEqual(SCANNER.mask(masked), (masked, []))

    def test_a_found_secret_is_treated_as_valid_and_never_tried(self):
        # TK-SEC-006: there is no path that calls a service with what was found
        self.assertEqual({h['validity'] for h in SCANNER.scan(f'{IN_SOURCE} {SERVICE_JWT}')}, {'assumed_valid'})
        source = Path(secrets_scan.__file__).read_text(encoding='utf-8')
        for name in ('urllib', 'http', 'socket', 'subprocess', 'requests', 'transport'):
            self.assertNotRegex(source, rf'(?m)^\s*(import|from)\s+\S*{name}')

    def test_the_ignore_rules_are_a_list_with_reasons(self):
        # TK-SEC-010 驗收
        self.assertTrue(secrets_scan.IGNORED)
        for rule in secrets_scan.IGNORED:
            self.assertTrue(rule['pattern'].strip() and rule['reason'].strip())


class TheProjectsFiles(unittest.TestCase):
    """TK-SEC-010, TK-SEC-011: source, configuration and build output are all covered."""

    def setUp(self):
        self.found = secrets_scan.scan_project(SCANNER, planted_project(self))

    def test_a_secret_is_found_in_each_kind_of_file(self):
        by_kind = {}
        for f in self.found['findings']:
            by_kind.setdefault(f['kind'], []).append((f['file'], f['type']))
        self.assertEqual(by_kind['source'], [(POLICIES, 'supabase_secret')])
        self.assertEqual(by_kind['config'], [('supabase/config.toml', 'assigned_secret')])
        self.assertEqual(sorted(by_kind['build_artifact']),
                         [('.next/static/chunks/main.js', 'supabase_secret'), ('.next/static/chunks/main.js', 'supabase_service_role_jwt'),
                          ('.next/static/chunks/main.js.map', 'supabase_secret')])
        self.assertTrue(all(self.found['files'][k] > 0 for k in secrets_scan.KINDS))

    def test_a_secret_in_static_chunks_is_a_frontend_candidate(self):
        self.assertEqual({f['frontend'] for f in self.found['findings'] if f['kind'] == 'build_artifact'}, {True})
        self.assertEqual({f['frontend'] for f in self.found['findings'] if f['kind'] != 'build_artifact'}, {False})

    def test_the_publishable_key_is_no_finding(self):
        self.assertFalse([f for f in self.found['findings'] if f['file'] == '.env.local'])

    def test_no_value_is_in_the_record(self):
        text = everything(self.found)
        for value in PLANTED:
            self.assertNotIn(value, text)

    def test_a_file_that_cannot_be_scanned_is_listed_not_passed_over(self):
        project = planted_project(self)
        (project / 'logo.bin').write_bytes(b'\xff\xfe\x00binary')
        (project / 'huge.js').write_text('x' * (secrets_scan.FILE_LIMIT + 1))
        found = secrets_scan.scan_project(SCANNER, project)
        self.assertEqual(sorted(n['file'] for n in found['not_scanned']), ['huge.js', 'logo.bin'])


class BeforeAnythingIsSent(unittest.TestCase):
    """TK-SEC-001: nothing reaches the model that the scan did not mask."""

    @classmethod
    def setUpClass(cls):
        cls.result, cls.adapter, cls.project = run_planted(cls, recorded(documents=blocks(output([{
            **CANDIDATE, 'claim': f'The policy compares a header with the key {IN_OUTPUT}, so any caller holding it reads every row.'}]))))
        cls.rep = cls.result.report

    @classmethod
    def addCleanup(cls, *args):  # planted_project() registers its cleanup on the class
        cls.addClassCleanup(*args)

    def test_the_planted_secret_is_in_no_input_of_the_model(self):
        # #15 驗收 1
        self.assertEqual(len(self.adapter.requests), 5)
        sent = everything(self.adapter.requests)
        for value in PLANTED:
            self.assertNotIn(value, sent)
        documents = next(r for r in self.adapter.requests if r['task']['id'] == DOCUMENTS)
        leaky = next(p for p in documents['slice']['policies'] if p['name'] == 'service callers read documents')
        self.assertRegex(leaky['using'], r"= '<SECRET:supabase_secret:fp=[0-9a-f]{16}>'")  # the type survives, the value does not
        task = next(t for t in self.rep['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertEqual((task['secrets']['sent'], task['secrets']['input_masked'], task['outcome']), (True, 1, 'answered'))

    def test_a_secret_in_the_models_output_is_masked_again(self):
        # #15 驗收 3, TK-SEC-004
        (candidate,) = self.rep['model_review']['candidates']
        self.assertNotIn(IN_OUTPUT, candidate['claim'])
        self.assertRegex(candidate['claim'], r'the key <SECRET:supabase_secret:fp=[0-9a-f]{16}>, so')
        self.assertEqual(self.rep['model_review']['secrets']['output_masked'], 1)

    def test_no_value_is_in_the_report_or_its_markdown(self):
        # #15 驗收 4, TK-SEC-005
        self.assertEqual(report.validate(self.rep), [])
        for value in PLANTED:
            self.assertNotIn(value, everything(self.rep))
            self.assertNotIn(value, self.result.markdown)

    def test_the_report_lists_what_the_files_hold_without_the_values(self):
        project = self.rep['model_review']['secrets']['project']
        self.assertTrue(project['scanned'])
        self.assertEqual(sorted({(f['kind'], f['type']) for f in project['findings']}),
                         [('build_artifact', 'supabase_secret'), ('build_artifact', 'supabase_service_role_jwt'),
                          ('config', 'assigned_secret'), ('source', 'supabase_secret')])
        self.assertEqual({f['validity'] for f in project['findings']}, {'assumed_valid'})
        section = self.result.markdown.split('**機密掃描與遮罩', 1)[1].split('\n- **', 1)[0]
        for part in ('可能出現在前端產物，尚未驗證是否可下載', '.next/static/chunks/main.js', '忽略規則清單', '視為有效', '建置產物'):
            self.assertIn(part, section)

    def test_the_same_secret_has_the_same_fingerprint_in_the_slice_and_in_the_file_scan(self):
        documents = next(r for r in self.adapter.requests if r['task']['id'] == DOCUMENTS)
        in_slice = everything(documents['slice']).split('<SECRET:supabase_secret:fp=', 1)[1][:16]
        in_file = next(f['fingerprint'] for f in self.rep['model_review']['secrets']['project']['findings'] if f['kind'] == 'source')
        self.assertEqual(in_slice, in_file)


class Failing:
    """A scanner that fails where its test says: on scanning, on masking, or by leaving a secret in place."""
    rule_version = 'failing'

    def __init__(self, how, only=None):
        self.how, self.only, self.inner = how, only, secrets_scan.Scanner('test-salt')

    def _hit(self, text):
        return self.only is None or self.only in text

    def scan(self, text):
        if self.how == 'scan' and self._hit(text):
            raise RuntimeError(f'scanner crashed on {text[:20]!r}')
        return self.inner.scan(text)

    def mask(self, text):
        if self._hit(text):
            if self.how == 'timeout':
                raise TimeoutError
            if self.how == 'mask':
                raise OSError('scanner binary missing')
            if self.how == 'leaves':
                return text, self.inner.scan(text)
        return self.inner.mask(text)


class WhenTheScanFails(unittest.TestCase):
    """TK-SEC-002: nothing is sent, the task is blocked, and the original is never sent instead."""

    def test_a_failed_or_timed_out_scan_sends_nothing(self):
        # #15 驗收 2
        for how in ('mask', 'timeout'):
            with self.subTest(how=how):
                result, adapter, _ = run_planted(self, scanner=Failing(how))
                reviewed = result.report['model_review']
                self.assertEqual(adapter.requests, [])
                self.assertEqual({t['outcome'] for t in reviewed['tasks']}, {'secret_scan_failed'})
                self.assertEqual({t['coverage'] for t in reviewed['tasks']}, {'blocked'})
                self.assertEqual(len(reviewed['secrets']['not_sent']), 5)
                self.assertNotEqual(result.report['status'], 'completed')
                self.assertEqual(report.validate(result.report), [])
                for value in PLANTED:
                    self.assertNotIn(value, everything(result.report))

    def test_only_the_slice_that_could_not_be_scanned_is_held_back(self):
        result, adapter, _ = run_planted(self, scanner=Failing('mask', only=IN_SOURCE))
        self.assertEqual(sorted(r['task']['id'] for r in adapter.requests),
                         sorted(f'database:public.{t}' for t in ('tenants', 'memberships', 'document_shares', 'announcements')))
        blocked = next(t for t in result.report['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertEqual((blocked['outcome'], blocked['secrets']['sent'], blocked['item_states']), ('secret_scan_failed', False, []))
        self.assertIn('nothing was sent', blocked['detail'])
        self.assertNotEqual(result.report['status'], 'completed')

    def test_a_masking_that_leaves_a_secret_in_place_is_not_trusted(self):
        # the masked copy is scanned again; the one slice that still holds a secret is not sent
        result, adapter, _ = run_planted(self, scanner=Failing('leaves'))
        self.assertNotIn(DOCUMENTS, [r['task']['id'] for r in adapter.requests])
        self.assertEqual(result.report['model_review']['secrets']['not_sent'], [DOCUMENTS])
        for value in PLANTED:
            self.assertNotIn(value, everything(adapter.requests))
        task = next(t for t in result.report['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertIn('could not be verified', task['detail'])

    def test_a_slow_scan_is_a_failed_scan(self):
        with unittest.mock.patch.object(secrets_scan, 'TIME_LIMIT', -1.0):
            with self.assertRaisesRegex(secrets_scan.ScanFailed, 'longer than'):
                secrets_scan.mask_text(SCANNER, 'text')

    def test_an_answer_that_cannot_be_scanned_is_not_used(self):
        answer = blocks(output([{**CANDIDATE, 'claim': f'see {IN_OUTPUT}'}]))
        result, adapter, _ = run_planted(self, recorded(documents=answer), scanner=Failing('mask', only=IN_OUTPUT))
        task = next(t for t in result.report['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertEqual((task['outcome'], task['coverage'], task['secrets']['sent']), ('secret_scan_failed', 'blocked', True))
        self.assertEqual(result.report['model_review']['candidates'], [])
        self.assertNotIn(IN_OUTPUT, everything(result.report))

    def test_what_a_provider_says_about_a_failure_is_masked_too(self):
        refusal = {'error': 'unavailable', 'detail': f'upstream rejected key {IN_OUTPUT}'}
        result, _, _ = run_planted(self, recorded(documents=refusal))
        task = next(t for t in result.report['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertEqual(task['outcome'], 'unavailable')
        self.assertNotIn(IN_OUTPUT, task['detail'])
        self.assertIn('<SECRET:supabase_secret:', task['detail'])

    def test_a_project_scan_that_fails_is_reported_as_not_done(self):
        result, _, _ = run_planted(self, scanner=Failing('scan', only=IN_ARTIFACT))
        project = result.report['model_review']['secrets']['project']
        self.assertEqual(project['scanned'], False)
        self.assertIn('did not complete', project['problem'])
        self.assertNotIn(IN_ARTIFACT, everything(result.report))
        self.assertIn('沒有掃描不代表沒有機密', result.markdown)


class NoValueIsKept(unittest.TestCase):
    """TK-SEC-005: neither the journal nor the report keeps a value."""

    def test_the_journal_of_the_run_holds_no_value(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        log = journal.Journal(out)
        run_planted(self, recorded(documents=blocks(output([{**CANDIDATE, 'claim': f'see {IN_OUTPUT}'}]))), journal=log)
        log.close()
        text = (out / journal.FILE).read_text(encoding='utf-8')
        for value in PLANTED:
            self.assertNotIn(value, text)

    def test_a_key_where_what_the_model_said_is_cut_leaves_nothing_of_itself(self):
        """#214 (TK-SEC-001): what a provider says about a failure is kept to DETAIL_LIMIT characters. Cut first, a key
        across the cut kept a part too short for any rule; masked first, only its placeholder can be cut."""
        from toolkit import injection
        from toolkit.tests.test_injection import DOCUMENTS, recorded as injected, scan_with
        key = made('sk-', 'proj-', 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8')
        detail = 'e' * (injection.DETAIL_LIMIT - 11) + ' ' + key + ' and more'  # the key starts 10 before the cut
        rep, _ = scan_with(injected(documents={'error': 'unavailable', 'detail': detail}))
        task = next(t for t in rep['model_review']['tasks'] if t['task_id'] == DOCUMENTS)
        self.assertTrue(task['detail'].endswith('[cut]'))
        self.assertNotIn(made('sk-', 'proj-'), task['detail'])
        self.assertNotIn(key[:12], json.dumps(rep))

    def test_the_report_cannot_claim_a_task_was_sent_when_its_scan_failed(self):
        result, _, _ = run_planted(self, scanner=Failing('mask', only=IN_SOURCE))
        doc = copy.deepcopy(result.report)
        next(t for t in doc['model_review']['tasks'] if t['task_id'] == DOCUMENTS)['secrets']['sent'] = True
        self.assertTrue(any('TK-SEC-002' in p or 'not_sent' in p for p in report.validate(doc)))
        doc = copy.deepcopy(result.report)
        doc['model_review']['secrets']['validity'] = 'expired'
        self.assertTrue(report.validate(doc))

    def test_a_review_without_a_scanner_still_scans(self):
        # TK-SEC-001: no path goes round the scan; the default is the built-in scanner, not none
        from toolkit.tests.test_model_review_path import files, sample_inventory, REQUIREMENTS
        adapter = adapters.Replay(recorded())
        got = model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter, data_context='public_approved_sample')
        self.assertEqual(got['secrets']['rule_version'], 'secret-rules-v6')
        self.assertTrue(all(t['secrets']['sent'] for t in got['tasks']))

    def test_scan_uses_control_zone_salt_not_manifest_id_and_blocks_when_missing(self):
        # 〈定義：機密掃描與遮罩〉 佔位符, TK-SEC-003, TK-SEC-005
        from toolkit import control
        from toolkit.tests.test_scan import project_salt
        project = planted_project(self)
        m1 = manifest('vulnerable')
        m1['target'] = {'project': str(project), 'source_digest': e1.source_digest(project)}
        m2 = copy.deepcopy(m1)
        m2['id'] = 'completely-different-manifest-id'
        r1 = scan.run(m1, prepare=ready_stack(), model=adapters.Replay(recorded())).report
        r2 = scan.run(m2, prepare=ready_stack(), model=adapters.Replay(recorded())).report
        fp1 = next(f['fingerprint'] for f in r1['model_review']['secrets']['project']['findings'] if f['kind'] == 'source')
        fp2 = next(f['fingerprint'] for f in r2['model_review']['secrets']['project']['findings'] if f['kind'] == 'source')
        self.assertEqual(fp1, fp2)
        m3 = copy.deepcopy(m1)
        m3['secret_salt'] = project_salt(project, 'another-project-secret-salt-0123456789')
        r3 = scan.run(m3, prepare=ready_stack(), model=adapters.Replay(recorded())).report
        fp3 = next(f['fingerprint'] for f in r3['model_review']['secrets']['project']['findings'] if f['kind'] == 'source')
        self.assertNotEqual(fp1, fp3)

        # Missing secret_salt blocks preflight and sends nothing to the model
        m_missing = copy.deepcopy(m1)
        del m_missing['secret_salt']
        adapter = adapters.Replay(recorded())
        blocked = scan.run(m_missing, model=adapter).report
        self.assertEqual(blocked['status'], 'blocked')
        self.assertEqual(adapter.requests, [])

        # Short salt (< 16 bytes) or salt inside sample source is refused
        bad_path = Path(tempfile.mkdtemp()) / 'short-salt.json'
        self.addCleanup(shutil.rmtree, bad_path.parent, True)
        m_short = copy.deepcopy(m1)
        m_short['secret_salt'] = {'path': str(bad_path), 'digest': control.write(bad_path, {'salt': 'too-short'}, project, what='secret salt')}
        adapter = adapters.Replay(recorded())
        blocked_short = scan.run(m_short, model=adapter).report
        self.assertEqual(blocked_short['status'], 'blocked')
        self.assertEqual(adapter.requests, [])


# #109: every rule, with the secret written straight after and before Chinese text. A str pattern counts CJK
# characters as word characters, so a rule bounded by `\b` saw no boundary there and let the secret through.
NEXT_TO_CHINESE = {
    'aws_access_key': '金鑰AKIAIOSFODNN7EXAMPLE說明',
    'github_token': '測試用金鑰ghp_' + 'a' * 36 + '。',
    'openai_key': '金鑰sk-proj-' + 'b' * 24 + '，請勿外流',
    'google_api_key': '金鑰AIza' + 'c' * 35 + '說明',
    'supabase_secret': '金鑰sb_secret_' + 'd' * 20 + '說明',
    'supabase_access_token': '權杖sbp_' + 'e' * 40 + '說明',
    'connection_password': '連線postgres://app:hunter2pass@db.internal/app 備註',
    'assigned_secret': '設定JWT_SECRET = "super-secret-value-123"，正式環境另設',
    'assigned_secret_unquoted': '設定DATABASE_PASSWORD=super-unquoted-secret-123\n',
    'private_key': '私鑰-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----結尾',
    'supabase_service_role_jwt': '服務金鑰' + jwt('service_role') + '說明',
    # v6 (#214); the values are put together, as in TheRulesOfV6
    'stripe_key': '金鑰' + 'sk_' + 'live_' + 'f' * 24 + '說明',
    'slack_token': '權杖' + 'xox' + 'b-' + '1234567890-' + 'g' * 20 + '說明',
    'bearer_token': '標頭Authorization: Bearer ' + 'h' * 24 + '\n',
}
VALUES = {
    'aws_access_key': 'AKIAIOSFODNN7EXAMPLE', 'github_token': 'ghp_' + 'a' * 36, 'openai_key': 'sk-proj-' + 'b' * 24,
    'google_api_key': 'AIza' + 'c' * 35, 'supabase_secret': 'sb_secret_' + 'd' * 20, 'connection_password': 'hunter2pass',
    'supabase_access_token': 'sbp_' + 'e' * 40,
    'assigned_secret': 'super-secret-value-123', 'assigned_secret_unquoted': 'super-unquoted-secret-123',
    'private_key': 'MIIEow', 'supabase_service_role_jwt': jwt('service_role'),
    'stripe_key': 'sk_' + 'live_' + 'f' * 24, 'slack_token': 'xox' + 'b-' + '1234567890-' + 'g' * 20, 'bearer_token': 'h' * 24,
}


class SecretsNextToNonAsciiText(unittest.TestCase):
    """#109; TK-SEC-001, TK-SEC-010: a boundary is an ASCII letter, digit or underscore, and nothing else."""

    def test_every_rule_finds_its_secret_next_to_chinese(self):
        self.assertEqual(set(NEXT_TO_CHINESE), {name for name, _, _ in secrets_scan.RULES} - {'jwt'} | {'supabase_service_role_jwt'})
        for kind, text in NEXT_TO_CHINESE.items():
            with self.subTest(kind=kind):
                masked, hits = SCANNER.mask(text)
                self.assertEqual([h['type'] for h in hits], [kind])
                self.assertNotIn(VALUES[kind], masked)
                self.assertEqual(SCANNER.scan(masked), [])
                self.assertTrue(masked.startswith(text[:2]))  # the Chinese around it is kept

    def test_other_spacing_quoting_and_case_are_found(self):
        for text, value in (('API_KEY\u3000=\u3000"abcdefghijklmnop"', 'abcdefghijklmnop'),  # full-width spaces
                            ('API_KEY\u00a0=\u00a0"abcdefghijklmnop"', 'abcdefghijklmnop'),  # no-break spaces
                            ('API_KEY = "abcdefghijklmnop\'', 'abcdefghijklmnop'),       # quotes that do not match
                            ('x=-postgres://admin:hunter2pw@db', 'hunter2pw'),           # a dash before the scheme
                            ('POSTGRES://admin:hunter2pw@db', 'hunter2pw'),              # an upper-case scheme
                            ('Postgresql://admin:hunter2pw@db', 'hunter2pw')):
            with self.subTest(text=text):
                masked, hits = SCANNER.mask(text)
                self.assertEqual(len(hits), 1)
                self.assertNotIn(value, masked)

    def test_a_key_inside_a_longer_ascii_word_is_still_not_a_key(self):
        # The boundary is not dropped, only made ASCII: these are not keys, as before.
        for text in ('XAKIAIOSFODNN7EXAMPLE', 'AKIAIOSFODNN7EXAMPLEX', 'mask_sk-' + 'b' * 24, 'xghp_' + 'a' * 36,
                     '_AIza' + 'c' * 35, 'AIza' + 'c' * 36):
            with self.subTest(text=text):
                self.assertEqual(SCANNER.scan(text), [])

    def test_public_keys_stay_public(self):
        for text in ('公開金鑰' + PUBLISHABLE + '說明', '匿名金鑰' + ANON_JWT + '說明'):
            with self.subTest(text=text):
                self.assertEqual(SCANNER.scan(text), [])

    def test_the_rule_version_says_the_rules_changed(self):
        self.assertEqual(secrets_scan.RULE_VERSION, 'secret-rules-v6')
        self.assertEqual({h['rule_version'] for h in SCANNER.scan(NEXT_TO_CHINESE['aws_access_key'])}, {'secret-rules-v6'})

    def test_v5_catches_quoted_json_keys_whitespace_jwts_and_github_pat(self):
        import base64
        b64 = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip('=')  # noqa: E731
        ws_jwt = f'{b64(" { \"alg\": \"HS256\" } ")}.{b64("{ \"role\": \"service_role\" }")}.sig0123456789'
        self.assertFalse(ws_jwt.startswith('eyJ'))
        json_text = '{"API_' + 'KEY": "' + 'my_secret_value_123", \'DB_' + 'PASSWORD\': \'' + 'another_secret_456\'}'
        pat = 'github_' + 'pat_' + '11ABCDEFG0123456789_' + 'abcdefghijklmnop'
        for label, text, expected_types in (
                ('json/dict quoted keys', json_text, ['assigned_secret', 'assigned_secret']),
                ('whitespace service_role jwt', f'token={ws_jwt}', ['supabase_service_role_jwt']),
                ('github fine-grained pat', f'tok={pat}', ['github_token'])):
            with self.subTest(label):
                masked, hits = SCANNER.mask(text)
                self.assertEqual([h['type'] for h in hits], expected_types)
                self.assertEqual(SCANNER.scan(masked), [])
                self.assertEqual(hits, by_the_patterns(SCANNER, text))


def assert_blocked_at_preflight(test, result, adapter, reason):
    """The run was blocked before anything was sent, for a reason that names reason; its report is valid."""
    test.assertEqual(report.validate(result.report), [])
    test.assertEqual(result.report['status'], 'blocked')
    preflight = next(s for s in result.report['stages'] if s['stage'] == 'preflight')
    test.assertIn(reason, preflight['reason'])
    test.assertEqual(adapter.requests, [])


def scripted_planted_run(test, policy_value, scanner=None, files=None):
    """A run on a scripted stack of the vulnerable sample with one policy comparing a header with policy_value, and
    files (path in the project -> text) added to the project."""
    from toolkit.tests import scripted
    root = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, root, True)
    project = root / 'project'
    shutil.copytree(SAMPLES / 'vulnerable', project)
    with open(project / POLICIES, 'a', encoding='utf-8') as f:
        f.write(f'\ncreate policy "service callers read documents" on public.documents\n  for select to authenticated\n'
                f"  using (current_setting('request.headers', true) = '{policy_value}');\n")
    for path, text in (files or {}).items():
        (project / path).parent.mkdir(parents=True, exist_ok=True)
        (project / path).write_text(text, encoding='utf-8')
    m = manifest('vulnerable')
    m['target'] = {'project': str(project), 'source_digest': e1.source_digest(project)}
    adapter = adapters.Replay(recorded())
    prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])))
    return scan.run(m, prepare=prepare, model=adapter, scanner=scanner), adapter


class TheRunMasksWithMazSecrets(unittest.TestCase):
    """#109; TK-SEC-001; 〈定義：機密掃描與遮罩〉 送出前: one scanner, maz-secrets, on every machine. Without its
    executable the run is blocked; the built-in scanner never masks in its place."""

    def test_a_key_next_to_chinese_in_a_policy_is_not_sent(self):
        result, adapter = scripted_planted_run(self, '金鑰AKIAIOSFODNN7EXAMPLE')
        self.assertEqual(report.validate(result.report), [])
        self.assertTrue(adapter.requests)
        self.assertNotIn('AKIAIOSFODNN7EXAMPLE', everything(adapter.requests))
        self.assertIn('金鑰<SECRET:aws_access_key:fp=', everything(adapter.requests))
        self.assertNotIn('AKIAIOSFODNN7EXAMPLE', everything(result.report) + result.markdown)

    def test_the_run_masks_with_maz_secrets_and_names_its_executable(self):
        from toolkit import rust_bridge
        binary = rust_bridge.find_binary('maz-secrets')
        self.assertIsNotNone(binary, 'maz-secrets is not built: cargo build --locked --manifest-path rust/Cargo.toml')
        result, adapter = scripted_planted_run(self, IN_SOURCE)
        self.assertEqual(report.validate(result.report), [])
        reviewed = result.report['model_review']
        self.assertEqual(reviewed['secrets']['rule_version'], 'maz-secrets-rules-v6')
        self.assertEqual(reviewed['secrets']['scanner'],
                         {'name': 'maz-secrets', 'binary_sha256': rust_bridge.file_sha256(binary)})
        self.assertTrue(all(t['secrets']['sent'] for t in reviewed['tasks']))
        self.assertNotIn(IN_SOURCE, everything(adapter.requests))

    def test_when_maz_secrets_fails_the_built_in_scanner_does_not_stand_in(self):
        # The executable the run finds is the one that masks; when it fails, nothing is sent (TK-SEC-002)
        from toolkit import rust_bridge
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        marker, fake = root / 'called', root / 'maz-secrets'
        # It answers the check of its rules at preflight (an empty text), then fails on everything else with a
        # status that is not TOO_DEEP: a failure of any kind, in the middle of a run
        fake.write_text('#!/bin/sh\nrequest=$(cat)\ncase "$request" in\n'
                        '  *\'"text": ""\'*) echo \'{"rule_version": "maz-secrets-rules-v6", "hits": []}\';;\n'
                        f'  *) touch {marker}; exit 9;;\nesac\n')
        fake.chmod(0o755)
        with unittest.mock.patch.dict('os.environ', {'MAZ_MAZ_SECRETS_BIN': str(fake)}):
            result, adapter = scripted_planted_run(self, IN_SOURCE)
        self.assertTrue(marker.exists())
        reviewed = result.report['model_review']
        self.assertEqual(reviewed['secrets']['scanner']['binary_sha256'], rust_bridge.file_sha256(fake))
        self.assertFalse(any(t['secrets']['sent'] for t in reviewed['tasks']))
        self.assertEqual(adapter.requests, [])

    def stale(self, rules='maz-secrets-rules-v2'):
        """An executable that speaks the protocol and says it applies other rules; it leaves every text as it is."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        fake = root / 'maz-secrets'
        fake.write_text('#!/bin/sh\ncat > /dev/null\n'
                        f'echo \'{{"rule_version": "{rules}", "hits": [], "masked": "{IN_SOURCE}", "results": []}}\'\n')
        fake.chmod(0o755)
        return fake

    def test_an_executable_with_other_rules_blocks_the_run_before_anything_is_sent(self):
        # #165: built from an earlier source it speaks the same protocol and masks less; the report would say v3
        with unittest.mock.patch.dict('os.environ', {'MAZ_MAZ_SECRETS_BIN': str(self.stale())}):
            result, adapter = scripted_planted_run(self, IN_SOURCE)
        assert_blocked_at_preflight(self, result, adapter, "applies the rules 'maz-secrets-rules-v2'")
        self.assertIn('maz-secrets-rules-v6', next(s for s in result.report['stages'] if s['stage'] == 'preflight')['reason'])

    def test_the_bridge_takes_no_answer_from_an_executable_with_other_rules(self):
        from toolkit import rust_bridge
        for rules in ('maz-secrets-rules-v4', 'maz-secrets-rules-v5', 'maz-secrets-rules-v7', ''):
            scanner = rust_bridge.RustScanner(b'x' * 32, binary=self.stale(rules))
            for call in (lambda: scanner.scan('t'), lambda: scanner.mask('t'), lambda: scanner.mask_batch(['t']), scanner.check):
                with self.subTest(rules=rules), self.assertRaisesRegex(secrets_scan.ScanFailed, 'applies the rules'):
                    call()
        for body in ('[]', 'null', '{"hits": []}'):  # no rule version at all
            root = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, root, True)
            fake = root / 'maz-secrets'
            fake.write_text(f"#!/bin/sh\ncat > /dev/null\necho '{body}'\n")
            fake.chmod(0o755)
            with self.subTest(body=body), self.assertRaisesRegex(secrets_scan.ScanFailed, 'applies the rules None'):
                rust_bridge.RustScanner(b'x' * 32, binary=fake).scan('t')

    def test_the_built_executable_applies_the_rules_the_bridge_names(self):
        from toolkit import rust_bridge
        rust_bridge.RustScanner(b'x' * 32).check()  # raises when the build under rust/target is of another source

    def test_the_debug_build_is_found_before_a_release_build(self):
        # #165: the README, CI and the message of a missing binary say to build debug; a release build left from
        # an earlier checkout must not be the one that runs
        from toolkit import rust_bridge
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        for profile in ('debug', 'release'):
            (root / 'rust' / 'target' / profile).mkdir(parents=True)
            (root / 'rust' / 'target' / profile / 'maz-secrets').write_text(profile)
        with unittest.mock.patch.object(rust_bridge, 'REPO', root), unittest.mock.patch.dict('os.environ'):
            import os
            os.environ.pop('MAZ_MAZ_SECRETS_BIN', None)
            self.assertEqual(rust_bridge.find_binary('maz-secrets').read_text(), 'debug')
            (root / 'rust' / 'target' / 'debug' / 'maz-secrets').unlink()
            self.assertEqual(rust_bridge.find_binary('maz-secrets').read_text(), 'release')

    def test_without_the_executable_the_run_is_blocked(self):
        from toolkit import rust_bridge
        with unittest.mock.patch.object(rust_bridge, 'find_binary', return_value=None):
            result, adapter = scripted_planted_run(self, IN_SOURCE)
        assert_blocked_at_preflight(self, result, adapter, 'secret scanner: maz-secrets binary not built')

    def test_an_executable_that_cannot_be_read_blocks_the_run(self):
        # 〈定義：機密掃描與遮罩〉 送出前: its digest cannot be taken, so what would mask is not known
        import os
        from toolkit import rust_bridge
        if os.geteuid() == 0:
            self.skipTest('root reads a file whatever its mode')
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        unreadable = root / 'maz-secrets'
        shutil.copy2(rust_bridge.find_binary('maz-secrets'), unreadable)
        unreadable.chmod(0o000)
        self.addCleanup(unreadable.chmod, 0o700)
        with unittest.mock.patch.dict('os.environ', {'MAZ_MAZ_SECRETS_BIN': str(unreadable)}):
            self.assertEqual(rust_bridge.find_binary('maz-secrets'), unreadable)  # it is there: found, not readable
            result, adapter = scripted_planted_run(self, IN_SOURCE)
        assert_blocked_at_preflight(self, result, adapter, 'secret scanner: [Errno 13] Permission denied')

    def test_a_project_file_with_a_jwt_nested_too_deep_leaves_the_whole_project_unscanned(self):
        # 〈定義：機密掃描與遮罩〉 專案檔案掃描: one file that cannot be scanned, and no file's findings are listed
        deep = jwts.with_payload(jwts.nested(secrets_scan.MAX_DEPTH + 1))  # inside the payload object: one more than is read
        files = {'notes/token.txt': f'key = {deep}\n', 'supabase/.env.local': f'JWT_SECRET = "{IN_CONFIG}"\n'}
        for scanner in (None, secrets_scan.Scanner(b'deep-project-salt-0123456789')):  # maz-secrets, the built-in one
            with self.subTest(scanner='maz-secrets' if scanner is None else 'built-in'):
                result, adapter = scripted_planted_run(self, IN_SOURCE, scanner=scanner, files=files)
                self.assertEqual(report.validate(result.report), [])
                project = result.report['model_review']['secrets']['project']
                self.assertEqual(project['scanned'], False)
                self.assertEqual(project['problem'], secrets_scan.TOO_DEEP)
                self.assertNotIn('findings', project)  # the config file's secret is not listed either
                self.assertNotIn(deep, everything(result.report) + result.markdown)
                self.assertNotIn(IN_CONFIG, everything(result.report) + result.markdown)
                # the file is in no slice: the tasks are sent, masked
                self.assertTrue(adapter.requests)
                self.assertNotIn(IN_SOURCE, everything(adapter.requests))

    def test_an_override_naming_no_file_blocks_the_run_rather_than_use_another_build(self):
        # MAZ_MAZ_SECRETS_BIN names the executable: when it is not there, a build under rust/target does not stand in
        from toolkit import rust_bridge
        self.assertIsNotNone(rust_bridge.find_binary('maz-secrets'), 'this test needs a build under rust/target')
        missing = Path(tempfile.mkdtemp()) / 'no-such-maz-secrets'
        self.addCleanup(shutil.rmtree, missing.parent, True)
        with unittest.mock.patch.dict('os.environ', {'MAZ_MAZ_SECRETS_BIN': str(missing)}):
            self.assertIsNone(rust_bridge.find_binary('maz-secrets'))
            result, adapter = scripted_planted_run(self, IN_SOURCE)
        assert_blocked_at_preflight(self, result, adapter, 'secret scanner: maz-secrets binary not built')



def by_the_patterns(scanner, text):
    """The hits as RULES' patterns find them when each is matched from every position, and with every earlier
    span looked at for each new one: the scanner as it was before its finders, the reference they must equal."""
    found = []
    for kind, pattern, group in secrets_scan.RULES:
        for m in pattern.finditer(text):
            start, end = m.span(group)
            kind_here = secrets_scan._jwt_type(m.group(0)) if kind == 'jwt' else kind
            if kind_here is None or secrets_scan.PLACEHOLDER.fullmatch(text[start:end]) \
                    or any(s < end and start < e for s, e, _ in found):
                continue
            found.append((start, end, kind_here))
    return [{'type': kind, 'line': text.count('\n', 0, start) + 1, 'fingerprint': scanner._fingerprint(text[start:end]),
             'rule_version': secrets_scan.RULE_VERSION, 'validity': secrets_scan.VALIDITY}
            for start, end, kind in sorted(found)]


# Pieces of the rules, their separators and the characters IGNORECASE folds (İ ı ſ K), put together at random:
# every place where a start could fail, a stretch end or a match overlap another rule's.
FRAGMENTS = (
    'eyJ', 'eyJhbGciOiJIUzI1NiJ9', '.', '..', jwt('service_role'), jwt('anon'), jwt('service_role')[:40],
    '://', ':', '@', '/', 'a', 'A', 'z', '1', '_', '-', '+', ' ', '\n', '\t', ' ', '　', '"', "'", '<', '>',
    '=', ' = ', ': ', 'İ', 'ı', 'ſ', 'K', '金鑰', 'é',
    'postgres', 'postgres://user:hunter2pass@db', 'u:pppp', 'pass@', 'x' * 12, 'abcdefghijklmnop1234',
    'SECRET', 'ſecret', 'PASSWORD', 'passwd', 'PRIVATE_KEY', 'ACCESS_TOKEN', 'API_KEY', 'SERVICE_ROLE_KEY', 'MY_',
    '-----BEGIN ', 'RSA ', 'PRIVATE KEY-----', '-----END ', '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----',
    'sk-', 'proj-', 'sb_secret_', 'sbp_', 'sbp_' + 'e' * 19, 'sbp_v0_' + 'f' * 40, 'AIza', 'ghp_', 'AKIA', 'ABCDEFGHIJKLMNOP', '0123456789012345678901234',
    '<SECRET:jwt:fp=0123456789abcdef>', 'AIza' + 'B' * 35, 'AKIAABCDEFGHIJKLMNOP',
    'API_KEY = "abcdefghijklmnop1234"', "ſecret_x: 'abcdefghijklmn'", 'db_PASSWORD="short"', 'K_API_KEY="',
    'PRİVATE_KEY=', 'token.ACCESS_TOKEN = "abcdefghijklmnop"',
    '#', '\r\n', 'SECRET=', 'PASSWORD=  ', '.API_KEY =', '=\t', 'abcdefghijkl', ' # note\n',
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----',

    # v6 (#214): pieces of the Stripe, Slack and bearer rules and of the names with a dash or in camel case
    'sk_', 'rk_', 'live_', 'test_', 'xox', 'b-', 'p-', 'apiKey', 'api-key', 'x-', 'authToken', 'AUTH_TOKEN',
    'Authorization', 'authorization: ', 'Bearer ', 'bearer\t', '0123456789abcdefABCDEF',
)


class ASupabaseAccessToken(unittest.TestCase):
    """#182: a personal access token (sbp_) is a secret wherever it stands, under any name or none."""
    TOKEN = 'sbp_' + '0123456789abcdef' * 2 + '01234567'

    def types(self, text):
        return [h['type'] for h in SCANNER.scan(text)]

    def test_it_is_found_and_masked_whatever_stands_around_it(self):
        for text in (self.TOKEN, f'CI_JOB={self.TOKEN}', f'run --token {self.TOKEN} now', f'"{self.TOKEN}"',
                     f'權杖{self.TOKEN}。', f'x-{self.TOKEN}', 'sbp_' + 'a' * 20, 'sbp_v0_' + 'A' * 40):
            with self.subTest(text=text):
                self.assertEqual(self.types(text), ['supabase_access_token'])
                masked, hits = secrets_scan.mask_text(SCANNER, text)
                self.assertNotIn('sbp_', masked)
                self.assertIn('<SECRET:supabase_access_token:fp=', masked)

    def test_what_is_too_short_or_inside_a_longer_word_is_none(self):
        for text in ('sbp_' + 'a' * 19, 'sbp_', 'x' + self.TOKEN, '_' + self.TOKEN, '9' + self.TOKEN,
                     'sbp-' + 'a' * 40, 'SBP_' + 'a' * 40, 'sbp_' + 'a' * 10 + '-' + 'a' * 10):
            with self.subTest(text=text):
                self.assertEqual(self.types(text), [])


class TheFindersMatchThePatterns(unittest.TestCase):
    """〈定義：機密掃描與遮罩〉 掃描失敗 (TK-SEC-002): the finders of private_key, jwt, connection_password, assigned_secret
    and assigned_secret_unquoted, the overlap check and the line count give what RULES' patterns give, hit for hit."""

    def test_on_text_put_together_from_the_pieces_of_the_rules(self):
        import random
        for seed in range(400):
            rng = random.Random(seed)
            text = ''.join(rng.choice(FRAGMENTS) for _ in range(rng.randrange(1, 120)))
            with self.subTest(seed=seed):
                self.assertEqual(SCANNER.scan(text), by_the_patterns(SCANNER, text))

    def test_on_unquoted_values_that_hold_further_names(self):
        # #171: a value read once is kept for the names inside it; the names at its edges read their own
        for text in ('SECRET=a=PASSWORD=   longvalue12345', 'SECRET=a.PASSWORD=   longvalue12345 x',
                     'x.API_KEY =value123456789\n', 'SECRET=SECRET=abcdefghijkl # note', 'SECRET=abcdefghijkl\r\n',
                     'SECRET=abcdefghijk\n', 'SECRET=' * 5 + ' x', 'SECRET=' * 5 + 'abcdefghijkl',
                     'SECRET=abc=\tPASSWORD=abcdefghijklmnop', 'API_KEY=SECRET= abcdefghijklmnop',
                     'SECRET=abcdefghijklmnop PASSWORD=abcdefghijklmnop', 'SECRET=' * 3 + '\t# c\nPASSWORD=abcdefghijklm'):
            with self.subTest(text=text):
                self.assertEqual(SCANNER.scan(text), by_the_patterns(SCANNER, text))

    def test_on_the_shapes_that_were_slow_cut_short(self):
        for unit in SLOW_SHAPES.values():
            text = unit * (2000 // len(unit) + 1)
            with self.subTest(unit=unit[:30]):
                self.assertEqual(SCANNER.scan(text), by_the_patterns(SCANNER, text))


# The shapes on which a rule's pattern looked again at the same stretch for every start, and the shapes of
# #142 on which the Rust scanner did. 40 KB of "a." took 5 seconds before.
SLOW_SHAPES = {
    'scheme characters': 'a.', 'scheme characters with a dash': 'sk-', 'words of an assigned secret': 'SECRET',
    'names with a word': 'API_KEY_', 'secret prefixes': 'sb_secret_', 'JWT starts': 'eyJ', 'JWT first parts': 'eyJaaaaa.',
    'private key headers without an end': '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n',
    'BEGIN without a header end': '-----BEGIN something\n',
    'complete private key blocks': '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n',
    'supabase secrets': 'k = sb_secret_ABCDEFGHIJKLMNOPQRST\n', 'access token prefixes': 'sbp_',
    'access tokens too short': 'sbp_abc.', 'access tokens': 'k = sbp_0123456789abcdef0123 ', 'access keys': 'AKIAABCDEFGHIJKLMNOP ',
    'connection strings': 'postgres://user:hunter2pass@db.example/x\n',
    'assigned secrets': 'API_KEY = "abcdefghijklmnop1234"\n',
    'unquoted assignments that run into each other': 'SECRET=' * 4000 + ' x\n',  # #171
}


class TheScanTakesTimeInProportionToTheText(unittest.TestCase):
    """TK-SEC-002: a scan that takes longer than TIME_LIMIT fails, and then nothing is sent; a text that is merely
    large must not get there. A megabyte of each shape is scanned well within it. The bound tells linear from
    quadratic; it is not a benchmark."""
    BOUND_SECONDS = secrets_scan.TIME_LIMIT

    def test_a_megabyte_of_any_shape_is_masked_within_the_time_limit(self):
        import time
        for name, unit in SLOW_SHAPES.items():
            with self.subTest(name):
                text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
                began = time.monotonic()
                masked, hits = secrets_scan.mask_text(SCANNER, text)  # ScanFailed past TIME_LIMIT
                self.assertLess(time.monotonic() - began, self.BOUND_SECONDS)


class LocalSecretScan(unittest.TestCase):
    def test_no_model_scan_failure_is_partial_and_cannot_leak_scanner_input(self):
        result = scan.run(manifest('vulnerable'), prepare=ready_stack(), scanner=Failing('scan'))
        self.assertFalse(result.report['project_secrets']['scanned'])
        self.assertEqual(result.report['status'], 'partial')
        self.assertEqual(report.validate(result.report), [])
        self.assertNotIn('scanner crashed on', everything(result.report))
        self.assertIn('沒有掃描不代表沒有機密', result.markdown)

    def test_no_model_or_project_salt_is_needed_and_paths_cannot_confirm_exposure(self):
        project = planted_project(self)
        for name in ('.next/server/main.js', 'dist/server.map', 'public/app.js'):
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(IN_ARTIFACT)
        m = manifest('vulnerable')
        m.pop('secret_salt')
        m['target'] = {'project': str(project), 'source_digest': e1.source_digest(project)}
        result = scan.run(m, prepare=ready_stack())
        self.assertIsNone(result.report['model_review'])
        self.assertEqual(report.validate(result.report), [])
        found = result.report['project_secrets']['findings']
        by_path = {hit['file']: hit for hit in found}
        for name in ('.next/server/main.js', 'dist/server.map'):
            self.assertEqual(by_path[name]['exposure'], 'unverified')
            self.assertFalse(by_path[name]['frontend'])
        self.assertEqual(by_path['public/app.js']['exposure'], 'potentially_exposed')
        self.assertNotIn('瀏覽器可下載', result.markdown)
        self.assertNotIn(IN_ARTIFACT, result.markdown + everything(result.report))
        by_path['dist/server.map']['frontend'] = True
        self.assertTrue(report.validate(result.report))



class TheShapesJavaScriptAppsHoldSecretsIn(unittest.TestCase):
    """#214 (TK-SEC-001, TK-SEC-010): the shapes AI-written JavaScript apps hold secrets in, which v5 missed (v6)."""
    VALUE = made('Zq9', 'xW4', 'pL7', 'mN2', 'vB8', 'cR5')  # 18 characters a person might have typed

    def types(self, text):
        return [(h['type'], h['line']) for h in SCANNER.scan(text)]

    def masked(self, text, kind):
        out, hits = SCANNER.mask(text)
        self.assertEqual([h['type'] for h in hits], [kind], text)
        self.assertNotIn(self.VALUE, out)
        return out

    def test_the_rule_version_says_the_rules_changed(self):
        self.assertEqual(secrets_scan.RULE_VERSION, 'secret-rules-v6')

    def test_stripe_keys_are_found_wherever_they_stand(self):
        for key in (made('sk', '_live_', self.VALUE), made('rk', '_live_', self.VALUE), made('sk', '_test_', self.VALUE)):
            for text in (key, f'const stripe = new Stripe("{key}");', f'STRIPE={key}', f'金鑰{key}。'):
                with self.subTest(text=text):
                    out, hits = SCANNER.mask(text)
                    self.assertEqual([h['type'] for h in hits], ['stripe_key'])
                    self.assertNotIn(key, out)

    def test_slack_tokens_are_found(self):
        for kind in ('b', 'p', 'a', 'r', 's'):
            token = made('xox', kind, '-', '1234567890', '-', self.VALUE)
            with self.subTest(kind=kind):
                out, hits = SCANNER.mask(f'web.chat.postMessage({{ token: "{token}" }})')
                self.assertEqual([h['type'] for h in hits], ['slack_token'])
                self.assertNotIn(token, out)

    def test_names_in_camel_case_or_with_a_dash_are_names_of_secrets(self):
        for text in (f'apiKey: "{self.VALUE}"', f"const authToken = '{self.VALUE}';", f'secretKey: "{self.VALUE}"',
                     f'{{"x-api-key": "{self.VALUE}"}}', f'headers = {{"api-key": "{self.VALUE}"}}',
                     f'curl --api-key="{self.VALUE}" https://example.invalid', f'AUTH_TOKEN={self.VALUE}',
                     f'auth-token: "{self.VALUE}"', f'accessToken: "{self.VALUE}"', f'privateKey = "{self.VALUE}"',
                     f'serviceRoleKey: "{self.VALUE}"', f'service-role-key: "{self.VALUE}"'):
            with self.subTest(text=text):
                self.masked(text, 'assigned_secret_unquoted' if text.startswith('AUTH_TOKEN=') else 'assigned_secret')

    def test_a_bearer_token_after_authorization_is_found(self):
        token = made('Q1w2E3r4', 'T5y6U7i8', 'O9p0_-.~')
        for text in (f'Authorization: Bearer {token}', f'{{"Authorization": "Bearer {token}"}}',
                     f"headers.authorization = 'bearer {token}'", f'-H "authorization:Bearer\t{token}"'):
            with self.subTest(text=text):
                out, hits = SCANNER.mask(text)
                self.assertEqual([h['type'] for h in hits], ['bearer_token'])
                self.assertNotIn(token, out)
                self.assertIn('Bearer' if 'Bearer' in text else 'bearer', out)  # the scheme stays: only the token

    def test_a_bearer_token_that_is_a_jwt_is_judged_by_its_payload(self):
        """The anon key is public by design (ignore list); in a bearer header it stays public, and a service_role
        key there is still that."""
        self.assertEqual(SCANNER.scan(f'Authorization: Bearer {jwt("anon")}'), [])
        self.assertEqual([h['type'] for h in SCANNER.scan(f'Authorization: Bearer {jwt("service_role")}')],
                         ['supabase_service_role_jwt'])

    def test_what_only_looks_like_one_is_not_taken_for_a_secret(self):
        for text in ('apiKey: process.env.STRIPE_KEY', 'token: undefined', 'const apiKey = process.env.X;',
                     made('sk', '_live_', '...'), made('sk', '_live_', 'short'), 'Authorization: Bearer <token>',
                     'Authorization: Bearer ${TOKEN}', made('xox', 'b-'), 'authorization: Basic abc',
                     'my-api-keys-list', f'apiKey: "{made("short")}"'):
            with self.subTest(text=text):
                self.assertEqual(SCANNER.scan(text), [])


if __name__ == '__main__':
    unittest.main()
