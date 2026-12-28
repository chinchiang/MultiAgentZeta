"""A run that uses confirmed candidate test declarations (〈定義：威脅清單與受控轉換〉 候選來源的宣告, #194;
TK-THR-004, TK-DAT-010, TK-EVD-001, TK-REV-020): two runs over a scripted stack. The first, with a replayed
model, lists the declarations; a person decides on them with the tool; the second, with no model, runs the
accepted ones and no other."""
import copy
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from toolkit import adapters, control, declaration_decisions as decisions, report, scan, threats
from toolkit.tests import scripted
from toolkit.tests.test_candidate_declarations import sample_map
from toolkit.tests.test_declaration_decisions import NOW, PROJECT, sealed_report
from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded
from toolkit.tests.test_scripted_run import cases

OWNER = 'S2-OWNER-ONLY@documents'
DENIED = (403, [])
LEAKED = (200, [{'title': 'MARK-A-ALICE-PRIVATE', 'body': 'b'}])
ACTOR = 'Bearer token-same_tenant_non_owner'  # the identity of every declaration the rule listed for the candidate


class Setup:
    """The first run, its candidate declarations and the tool that decides on them; and the run that uses them.
    Mixed into a TestCase."""

    @classmethod
    def setUpClass(cls):
        cls.made = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.made.cleanup)
        sealed_report(cls.made.name)

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.work = Path(d.name)
        shutil.copytree(Path(self.made.name) / 'report', self.work / 'report')
        self.proposals = self.work / 'report' / 'candidate-declarations.json'
        self.record = self.work / 'control' / 'declaration-decisions.json'
        self.run_manifest = Path(self.made.name) / 'manifest.json'  # the run's: its salt keys the seal (#218)
        self.file = json.loads(self.proposals.read_text(encoding='utf-8'))
        self.group = self.file['groups'][0]
        self.ids = [e['declaration']['test_id'] for e in self.group['declarations']]
        self.read = self.ids[0]
        self.new = True

    def decide(self, action, *ids, confirmer='alice', reason='the read case is what the candidate claims'):
        out = io.StringIO()
        code = decisions.main([action, '--proposals', str(self.proposals), '--record', str(self.record), '--project',
                               str(PROJECT), '--manifest', str(self.run_manifest), '--confirmer', confirmer, '--reason', reason,
                               *[x for t in ids for x in ('--declaration', t)], *(['--new'] if self.new else [])],
                              out, now=NOW)
        self.assertEqual(code, 0, out.getvalue())
        self.new = False

    def exported(self):
        out = io.StringIO()
        self.assertEqual(decisions.main(['export', '--proposals', str(self.proposals), '--record', str(self.record),
                                         '--project', str(PROJECT), '--manifest', str(self.run_manifest)], out), 0)
        return json.loads(out.getvalue())

    def declared(self, test_id):
        """The declaration of the file as a ScanManifest gives it: with the candidate group it was listed for."""
        entry = next(e for e in self.group['declarations'] if e['declaration']['test_id'] == test_id)
        return {**entry['declaration'], 'candidate_group': self.group['group_id']}

    def manifest(self, tests, references=('candidate_declarations', 'declaration_decisions')):
        m = cases(('READ-other-tenant', 'TENANT-READ', {}))
        m['tests'] += copy.deepcopy(tests)
        refs = {'candidate_declarations': self.proposals, 'declaration_decisions': self.record}
        for key in references:
            m[key] = {'path': str(refs[key]), 'digest': control.file_digest(refs[key])}
        return m

    def second_run(self, m, attempt=DENIED, model=None):
        world = scripted.World(attempt=attempt)
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        rep = scan.run(m, prepare=prepare, model=model).report
        self.assertEqual(report.validate(rep), [])
        return rep, world

    def sent_for_the_candidate(self, world):
        """The requests of the data API made as the identity of the candidate's declarations."""
        return [c for c in world.http_calls if c[2].get('Authorization') == ACTOR and '/rest/v1/' in c[1]]

    def conversion(self, rep, test_id):
        return next(c for c in rep['conversions'] if c['declaration'] == test_id)

    def record_of(self, rep, test_id):
        return next(e for e in rep['execution_records'] if e['test_id'] == test_id)

    def model_threat(self, rep):
        found = [t for t in rep['threats'] if t['source'] == 'model']
        self.assertEqual(len(found), 1)
        return found[0]


class TwoRuns(Setup, unittest.TestCase):
    # --- the way through --------------------------------------------------------------------------------------

    def test_an_accepted_declaration_runs_in_the_next_run_and_the_report_says_where_it_came_from(self):
        self.decide('accept', self.read)
        given = self.exported()
        self.assertEqual(given['tests'], [self.declared(self.read)])  # only what was accepted, with its group
        m = cases(('READ-other-tenant', 'TENANT-READ', {}))
        m['tests'] += given['tests']
        m.update({k: given[k] for k in ('candidate_declarations', 'declaration_decisions')})
        rep, world = self.second_run(m)  # no model in this run
        self.assertIsNone(rep['model_review'])
        source = {'group_id': self.group['group_id'], 'run_id': self.file['run_id'], 'confirmer': 'alice',
                  'decided_at': NOW, 'reason': 'the read case is what the candidate claims'}
        c = self.conversion(rep, self.read)
        self.assertEqual((c['result'], c['threat_id'], c['candidate']), ('converted', f'THR:{OWNER}:documents:read', source))
        self.assertEqual(list(c['preconditions'].values()), [True] * 7)
        ex = self.record_of(rep, self.read)
        self.assertEqual((ex['result'], ex['candidate']), ('passed', source))
        self.assertTrue(ex['evidence'])
        self.assertEqual(len(self.sent_for_the_candidate(world)), 1)
        # the declaration that names no candidate group is as before
        self.assertIsNone(self.conversion(rep, 'TENANT-READ')['preconditions']['candidate_confirmed'])
        self.assertNotIn('candidate', self.conversion(rep, 'TENANT-READ'))
        self.assertNotIn('candidate', self.record_of(rep, 'TENANT-READ'))
        # the threat from the model: scheduled, with its test, and still a candidate with what the test does not show
        t = self.model_threat(rep)
        self.assertEqual((t['state'], t['declarations'], t['group_id'], t['threat_id']),
                         ('scheduled', [self.read], self.group['group_id'], self.group['threat_id']))
        self.assertEqual(t['carried_from'], {'run_id': self.file['run_id'], 'digest': control.file_digest(self.proposals)})
        self.assertEqual((t['rule'], t['candidate_ids'], t['checklist_item']),
                         (self.group['rule'], self.group['candidate_ids'], 'CL-AUTHZ-OBJ-001'))
        self.assertRegex(t['rule'], r'^rb-[0-9a-f]{12}$')  # the review bundle of the run that raised the candidate
        self.assertIn('a candidate, not a result', t['reason'])
        self.assertIn('a path the candidate claims that those cannot express is not tried', t['reason'])
        self.assertEqual(rep['candidate_declarations'], {**m['candidate_declarations'], 'run_id': self.file['run_id']})
        self.assertEqual(rep['declaration_decisions'], m['declaration_decisions'])
        # the test passed: that is a finding that was not reproduced, not a candidate ruled out (TK-HRV-002, #195)
        self.assertEqual([(f['status'], f['candidate_groups'], f['execution_record_ids']) for f in rep['findings']],
                         [('not_reproduced', [self.group['group_id']], [ex['id']])])
        text = report.render_markdown(rep)
        row = next(line for line in text.splitlines() if line.startswith(f'| `{t["threat_id"]}`'))
        self.assertIn('| 已排程 |', row)
        self.assertIn(f'為這個候選列出並經人確認的宣告已成為測試：`{self.read}`（通過）', row)
        self.assertIn('不算被測過', row)
        self.assertIn(f'`{self.read}`：候選組 `{self.group["group_id"]}`；由 alice 於 {NOW} 接受', text)
        self.assertIn('工具沒有向平台查證身分', text)

    def test_a_finding_on_such_a_test_traces_back_to_the_candidate(self):
        self.decide('accept', self.read)
        rep, _ = self.second_run(self.manifest([self.declared(self.read)]), attempt=LEAKED)
        ex = self.record_of(rep, self.read)
        self.assertEqual(ex['result'], 'failed')
        finding = next(f for f in rep['findings'] if ex['id'] in f['execution_record_ids'])
        self.assertEqual(finding['candidate_groups'], [self.group['group_id']])
        # from the finding: the test and its evidence, who confirmed it, the run and the review bundle of the candidate
        self.assertEqual((ex['candidate']['confirmer'], ex['candidate']['run_id']), ('alice', self.file['run_id']))
        self.assertTrue(ex['evidence'])
        t = self.model_threat(rep)
        self.assertEqual((t['group_id'], t['declarations'], t['rule']), (finding['candidate_groups'][0], [self.read], self.group['rule']))
        other = next(f for f in rep['findings'] if ex['id'] not in f['execution_record_ids'])
        self.assertNotIn('candidate_groups', other)  # the finding of the declared test names no candidate
        self.assertIn(f'`{finding["id"]}` 所依據的測試中，有為候選組 `{self.group["group_id"]}` 列出並經人確認的宣告',
                      report.render_markdown(rep))

    def test_a_review_that_raises_the_same_candidate_again_lists_one_threat(self):
        self.decide('accept', self.read)
        model = adapters.Replay(recorded(documents=blocks(output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'}))))
        rep, _ = self.second_run(self.manifest([self.declared(self.read)]), model=model)
        t = self.model_threat(rep)
        self.assertEqual((t['group_id'], t['state'], t['declarations']), (self.group['group_id'], 'scheduled', [self.read]))
        self.assertEqual(t['carried_from']['run_id'], self.file['run_id'])
        self.assertEqual(t['related_tests'], [self.read])
        self.assertNotIn('candidate_declarations', rep['model_review'])  # it has a test: nothing more is proposed

    # --- what does not run ------------------------------------------------------------------------------------

    def not_run(self, m, expect, world=None):
        """The declaration did not become a test, nothing was sent for it, and the record says why."""
        rep, world = self.second_run(m)
        c = self.conversion(rep, self.read)
        self.assertEqual((c['result'], c['template_id'], c['output_digest']), ('precondition_insufficient', None, None))
        self.assertEqual([name for name, held in c['preconditions'].items() if held is False], ['candidate_confirmed'])
        self.assertEqual([c['preconditions'][n] for n in threats.PRECONDITIONS[:6]], [True] * 6)
        self.assertIn(expect, c['reason'])
        self.assertEqual(c['candidate'], {'group_id': c['candidate']['group_id'], 'run_id': None, 'confirmer': None,
                                          'decided_at': None, 'reason': None})
        ex = self.record_of(rep, self.read)
        self.assertEqual((ex['result'], ex['evidence']), ('blocked', []))
        self.assertIn(expect, ex['error'])
        self.assertEqual(self.sent_for_the_candidate(world), [])  # no request
        self.assertEqual(self.record_of(rep, 'TENANT-READ')['result'], 'passed')  # the rest of the run goes on
        self.assertEqual(rep['findings'], [])
        return rep

    def test_a_declaration_nobody_decided_on_is_not_run(self):
        self.decide('accept', self.ids[2])  # another declaration of the group
        rep = self.not_run(self.manifest([self.declared(self.read)]), 'nobody decided on this declaration')
        t = self.model_threat(rep)
        self.assertEqual((t['state'], t['declarations']), ('untested', []))
        self.assertIn('No declaration listed for it became a test', t['reason'])
        self.assertIn(self.read, t['reason'])

    def test_a_rejected_declaration_and_one_rejected_after_it_was_accepted_are_not_run(self):
        self.decide('reject', self.read, confirmer='bob', reason='not this one')
        self.not_run(self.manifest([self.declared(self.read)]), f'is a rejection, by bob at {NOW}')
        self.decide('accept', self.read)
        self.decide('reject', self.read, confirmer='carol', reason='changed my mind')
        self.not_run(self.manifest([self.declared(self.read)]), f'is a rejection, by carol at {NOW}')

    def test_a_confirmation_of_another_commit_is_not_used(self):
        self.decide('accept', self.read)
        m = self.manifest([self.declared(self.read)])
        m['commit'] = 'test-commit-0002'
        self.not_run(m, 'a confirmation holds for the commit it was made on')

    def test_a_declaration_whose_content_was_changed_is_not_run(self):
        self.decide('accept', self.read)
        for name, change in (('another row', {'resource_ref': 'MARK-A-ALICE-SHARED'}),
                             ('a field added', {'limits': {'timeout_seconds': 30}})):
            with self.subTest(name):
                self.not_run(self.manifest([{**self.declared(self.read), **change}]),
                             'its content was changed, or it was never listed')

    def test_a_declaration_that_names_another_group_or_one_the_file_does_not_hold_is_not_run(self):
        self.decide('accept', self.read)
        rep = self.not_run(self.manifest([{**self.declared(self.read), 'candidate_group': 'CG-000000000000'}]),
                           'the candidate group CG-000000000000 is not in the candidate declarations file')
        self.assertEqual([t for t in rep['threats'] if t['source'] == 'model'], [])  # no threat is made up for it

    def test_a_declaration_without_the_two_references_is_not_run(self):
        self.decide('accept', self.read)
        for references, missing in (((), 'no candidate_declarations and no declaration_decisions'),
                                    (('candidate_declarations',), 'no declaration_decisions'),
                                    (('declaration_decisions',), 'no candidate_declarations')):
            with self.subTest(references=references):
                self.not_run(self.manifest([self.declared(self.read)], references), f'the ScanManifest references {missing}')

    def test_a_candidate_group_that_is_not_an_identifier_is_a_format_error(self):
        self.decide('accept', self.read)
        for value in ('', None, ['CG-1'], 7):
            with self.subTest(value=value):
                rep, world = self.second_run(self.manifest([{**self.declared(self.read), 'candidate_group': value}]))
                c = self.conversion(rep, self.read)
                self.assertEqual(c['result'], 'format_error')
                self.assertIn('candidate_group must be the identifier of a candidate group', c['reason'])
                self.assertEqual(self.sent_for_the_candidate(world), [])

    def test_dropping_the_group_from_an_unconfirmed_declaration_makes_it_a_declaration_of_the_scan_manifest(self):
        # Whoever writes the ScanManifest may declare any test: the field is a claim about where one came from, and
        # only a declaration that makes the claim is held to the confirmation and reported as the candidate's test.
        entry = next(e for e in self.group['declarations'] if e['declaration']['test_id'] == self.read)
        rep, _ = self.second_run(self.manifest([entry['declaration']], references=()))
        self.assertEqual(self.conversion(rep, self.read)['result'], 'converted')
        self.assertNotIn('candidate', self.record_of(rep, self.read))
        self.assertEqual([t for t in rep['threats'] if t['source'] == 'model'], [])

    # --- the references ---------------------------------------------------------------------------------------

    def blocked(self, m, expect):
        world = scripted.World(attempt=DENIED)
        prepare, _ = scripted.prepare_with(world)
        rep = scan.run(m, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['status'], 'blocked')
        self.assertIn(expect, rep['status_reason'])
        self.assertEqual(world.http_calls, [])

    def test_a_reference_that_cannot_be_used_blocks_the_run_before_anything_starts(self):
        self.decide('accept', self.read)
        good = self.manifest([self.declared(self.read)])
        for key, what in (('candidate_declarations', 'candidate declarations file'),
                          ('declaration_decisions', 'confirmation record of candidate test declarations')):
            for name, change, expect in (
                    ('not a reference', lambda m, k: m.update({k: str(self.record)}), 'must reference a control-zone record by path and digest'),
                    ('another digest', lambda m, k: m[k].update(digest='sha256:' + '0' * 64), 'the ScanManifest says'),
                    ('a missing file', lambda m, k: m[k].update(path=str(self.work / 'gone.json')), 'does not exist'),
                    ('inside the source', lambda m, k: m[k].update(path=str(PROJECT / 'build-recipe.json')), 'is inside the sample source')):
                with self.subTest(key=key, name=name):
                    m = copy.deepcopy(good)
                    change(m, key)
                    self.blocked(m, expect)
                    self.blocked(m, what)

    def test_a_referenced_file_of_the_wrong_shape_blocks_the_run(self):
        self.decide('accept', self.read)
        for key, doc, expect in (
                ('candidate_declarations', {'rule': 'candidate-declarations-v1', 'groups': []}, 'not a candidate declarations file of the rule'),
                ('candidate_declarations', {**self.file, 'groups': [{**self.group, 'rule': None}]}, 'does not say which threat and candidates'),
                ('declaration_decisions', {'schema_version': '1', 'decisions': [{'decision': 'accept'}]}, 'is a required property')):
            with self.subTest(key=key, expect=expect):
                other = self.work / f'{key}-other.json'
                other.write_text(json.dumps(doc), encoding='utf-8')
                m = self.manifest([self.declared(self.read)])
                m[key] = {'path': str(other), 'digest': control.file_digest(other)}
                self.blocked(m, expect)

    def test_a_run_that_references_the_records_and_uses_none_of_them_is_as_before(self):
        self.decide('accept', self.read)
        rep, _ = self.second_run(self.manifest([]))
        self.assertEqual([t for t in rep['threats'] if t['source'] == 'model'], [])
        self.assertEqual([c['declaration'] for c in rep['conversions']], ['TENANT-READ'])
        self.assertIn('candidate_declarations', rep)  # what the run read is named all the same

    # --- the report check -------------------------------------------------------------------------------------

    def test_a_report_that_does_not_agree_with_itself_on_the_candidate_is_refused(self):
        self.decide('accept', self.read)
        rep, _ = self.second_run(self.manifest([self.declared(self.read)]), attempt=LEAKED)
        conv = lambda d: self.conversion(d, self.read)  # noqa: E731
        model = lambda d: next(t for t in d['threats'] if t['source'] == 'model')  # noqa: E731
        finding = lambda d: next(f for f in d['findings'] if 'candidate_groups' in f)  # noqa: E731
        for name, change, expect in (
                ('a test without its confirmation', lambda d: conv(d)['candidate'].update(confirmer=None), 'without its confirmation'),
                ('the check not held', lambda d: conv(d)['preconditions'].update(candidate_confirmed=None), 'without its confirmation'),
                ('a record that says otherwise', lambda d: self.record_of(d, self.read)['candidate'].update(confirmer='mallory'), 'do not say the same'),
                ('a record without it', lambda d: self.record_of(d, self.read).pop('candidate'), 'do not say the same'),
                ('a finding without its groups', lambda d: finding(d).pop('candidate_groups'), 'does not name the candidate groups'),
                ('a finding of another group', lambda d: finding(d).update(candidate_groups=['CG-x']), 'does not name the candidate groups'),
                ('the references dropped', lambda d: d.pop('declaration_decisions'), 'does not name the candidate declarations file and the confirmation record'),
                ('a threat of another file', lambda d: model(d)['carried_from'].update(digest='sha256:' + '1' * 64), 'is not carried from the candidate declarations file'),
                ('a threat without its test', lambda d: model(d).update(declarations=[], state='untested'), 'are not its converted denial declarations'),
                ('a scheduled threat with no test', lambda d: conv(d).pop('candidate'), 'are not its converted denial declarations'),
                ('a threat from the requirements carried', lambda d: d['threats'][0].update(carried_from=model(d)['carried_from']), 'says an earlier run raised it')):
            with self.subTest(name):
                doc = copy.deepcopy(rep)
                change(doc)
                self.assertTrue(any(expect in p for p in report.validate(doc)), report.validate(doc))


if __name__ == '__main__':
    unittest.main()
