"""Threat list and controlled conversion (〈定義：威脅清單與受控轉換〉; TK-THR-003, TK-THR-004, TK-THR-005,
TK-DAT-010, TK-RUN-007): through threats.generate / settle, and through scan.run() over a scripted stack."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from toolkit import inventory, report, scan, threats
from toolkit.tests import scripted
from toolkit.tests.test_scan import OWNER_ITEM, TENANT_ITEM, drop_identity, manifest, manifest_for_recipe_change
from toolkit.tests.test_scripted_run import cases, run

DENIED = (403, [])
NO_INVENTORY = inventory.not_read('not read in this test')


def item(item_id, resource, rule='deny', **changes):
    return {'item_id': item_id, 'source': 'S2', 'resource': resource, 'rule': rule, 'version': 1, 'status': 'accepted',
            'out_of_scope': False, **changes}


class GeneratingTheThreatList(unittest.TestCase):
    """TK-THR-003: the list comes from the requirements and the inventory, whatever any model said."""

    def test_every_denying_item_in_scope_gets_a_threat_for_each_operation_on_its_resource(self):
        found = threats.generate([item('S2-OWNER-ONLY@documents', 'documents')], NO_INVENTORY)
        self.assertEqual([t['threat_id'] for t in found], [f'THR:S2-OWNER-ONLY@documents:documents:{op}'
                                                           for op in ('read', 'create', 'update', 'delete')])
        read = found[0]
        self.assertEqual({k: read[k] for k in ('source', 'rule', 'requirement_id', 'requirement_version', 'resource', 'operation', 'weakness')},
                         {'source': 'requirement', 'rule': 'threat-authz-v1', 'requirement_id': 'S2-OWNER-ONLY@documents',
                          'requirement_version': 1, 'resource': 'documents', 'operation': 'read',
                          'weakness': 'object-level-authorization'})
        self.assertEqual(read['stride'], ['information_disclosure', 'elevation_of_privilege'])  # 〈定義：STRIDE 檢查方向〉
        self.assertEqual(found[2]['stride'], ['tampering', 'elevation_of_privilege'])

    def test_an_item_that_allows_or_is_out_of_scope_has_no_threat(self):
        items = [item('S1-PUBLIC', None, rule='allow', resources=['announcements']),
                 item('S2-OWNER-ONLY@archive', 'archive', out_of_scope=True)]
        self.assertEqual(threats.generate(items, NO_INVENTORY), [])

    def test_an_s1_item_gets_threats_on_each_of_its_resources(self):
        found = threats.generate([item('S1-STAFF-ONLY', None, resources=['salaries', 'reviews'])], NO_INVENTORY)
        self.assertEqual(sorted({t['resource'] for t in found}), ['reviews', 'salaries'])
        self.assertEqual(len(found), 8)

    def test_an_item_set_aside_still_has_its_threats(self):
        found = threats.generate([item('S2-OWNER-ONLY@documents', 'documents', status='not_applicable')], NO_INVENTORY)
        self.assertEqual({t['requirement_status'] for t in found}, {'not_applicable'})
        self.assertEqual(len(found), 4)

    def test_a_threat_names_the_table_and_the_policies_of_its_operation(self):
        from toolkit import extract
        from toolkit.tests.test_e1 import SAMPLES
        inv = inventory.inventory(extract.read_migrations(SAMPLES / 'vulnerable'))
        found = {t['operation']: t for t in threats.generate([item('S2-OWNER-ONLY@documents', 'documents')], inv)}
        # every select policy on the table, and no policy of another command
        self.assertEqual(found['read']['entries'][0], 'public.documents')
        self.assertIn('public.documents: tenant members read documents', found['read']['entries'])
        self.assertEqual(len(found['read']['entries']), 3)
        self.assertFalse([e for e in found['read']['entries'] if 'delete' in e or 'update' in e or 'create' in e])
        self.assertEqual(found['delete']['entries'], ['public.documents', 'public.documents: tenant members delete documents'])

    def test_a_resource_the_inventory_does_not_hold_is_still_listed_with_no_entry(self):
        found = threats.generate([item('S2-OWNER-ONLY@ghosts', 'ghosts')], NO_INVENTORY)
        self.assertEqual([t['entries'] for t in found], [[], [], [], []])


class SettlingTheStates(unittest.TestCase):
    """TK-THR-005, TK-RUN-007: scheduled, untested or unsupported; never safe."""

    TEMPLATES = {('documents', 'read'): ['cross-user-read-v1']}

    def settle(self, conversions, status='accepted', resource='documents'):
        found = threats.generate([item('S2-X@' + resource, resource, status=status)], NO_INVENTORY)[:1]
        return threats.settle(found, conversions, self.TEMPLATES)[0]

    def conv(self, result='converted', kind='denial', name='T1'):
        return {'declaration': name, 'threat_id': 'THR:S2-X@documents:documents:read', 'case_kind': kind, 'result': result}

    def test_a_converted_denial_declaration_schedules_the_threat(self):
        t = self.settle([self.conv(), self.conv(name='T2')])
        self.assertEqual((t['state'], t['reason'], t['declarations'], t['templates']),
                         ('scheduled', None, ['T1', 'T2'], ['cross-user-read-v1']))

    def test_a_threat_nothing_was_declared_for_is_untested(self):
        t = self.settle([])
        self.assertEqual((t['state'], t['reason'], t['declarations']), ('untested', 'no test was declared for it', []))

    def test_a_threat_whose_declarations_did_not_convert_is_untested_and_says_which(self):
        t = self.settle([self.conv('precondition_insufficient'), self.conv('format_error', name='T2')])
        self.assertEqual(t['state'], 'untested')
        self.assertIn('T1: precondition_insufficient', t['reason'])
        self.assertIn('T2: format_error', t['reason'])

    def test_allowed_cases_alone_do_not_test_a_threat(self):
        t = self.settle([self.conv(kind='allowed')])
        self.assertEqual((t['state'], t['reason']), ('untested', 'only allowed cases were declared for it'))

    def test_a_threat_no_template_tries_is_unsupported_and_needs_a_person(self):
        t = self.settle([], resource='announcements')
        self.assertEqual((t['state'], t['templates']), ('unsupported', []))
        self.assertIn('manual verification', t['reason'])

    def test_a_requirement_set_aside_leaves_its_threat_untested_with_that_reason(self):
        t = self.settle([], status='not_applicable')
        self.assertEqual((t['state'], t['reason']), ('untested', 'the requirement was set aside as not applicable to this resource'))

    def test_the_summary_counts_each_state(self):
        found = [{'state': s} for s in ('scheduled', 'untested', 'untested', 'unsupported')]
        self.assertEqual(threats.summary(found), {'total': 4, 'scheduled': 1, 'untested': 2, 'unsupported': 1})


def scan_of(m, world=None):
    rep, by_id, _ = run(m, world or scripted.World(attempt=DENIED))
    return rep, by_id, {c['declaration']: c for c in rep['conversions']}


def threat(rep, requirement, operation, resource='documents'):
    return next(t for t in rep['threats'] if t['threat_id'] == f'THR:{requirement}:{resource}:{operation}')


class TheThreatListOfARun(unittest.TestCase):
    def test_no_model_ran_and_the_requirements_still_have_their_threats_and_a_plan(self):
        # TK-THR-003 驗收: model_review is not_run, and every denying requirement in scope has its threats.
        rep, by_id, _ = scan_of(cases(('READ-other-tenant', 'R1', {})))
        stages = {s['stage']: s['status'] for s in rep['stages']}
        self.assertEqual((stages['model_review'], stages['threat_planning']), ('not_run', 'completed'))
        listed = json.loads(Path(rep['confirmation_list']['path']).read_text(encoding='utf-8'))
        denying = [i['item_id'] for i in listed['items'] if i['rule'] == 'deny' and not i['out_of_scope']]
        self.assertEqual(len(denying), 6)  # three S2 clauses on documents and on announcements
        self.assertEqual(sorted({t['requirement_id'] for t in rep['threats']}), sorted(denying))
        self.assertEqual(rep['threat_summary']['total'], 24)
        self.assertEqual({t['source'] for t in rep['threats']}, {'requirement'})
        self.assertEqual(threat(rep, TENANT_ITEM, 'read')['declarations'], ['R1'])
        self.assertEqual(by_id['R1']['result'], 'passed')

    def test_threats_without_a_test_are_untested_or_unsupported_and_the_run_is_still_completed(self):
        rep, _, _ = scan_of(cases(('READ-other-tenant', 'R1', {})))
        self.assertEqual(rep['status'], 'completed')  # TK-RUN-002: every planned test has a definite result
        self.assertEqual(rep['threat_summary'], {'total': 24, 'scheduled': 1, 'untested': 11, 'unsupported': 12})
        self.assertEqual((threat(rep, OWNER_ITEM, 'update')['state'], threat(rep, OWNER_ITEM, 'update')['reason']),
                         ('untested', 'no test was declared for it'))
        unsupported = threat(rep, OWNER_ITEM.replace('documents', 'announcements'), 'delete', 'announcements')
        self.assertEqual(unsupported['state'], 'unsupported')
        self.assertIn('manual verification', unsupported['reason'])

    def test_the_report_does_not_show_an_untested_threat_as_safe(self):
        # TK-RUN-007, TK-THR-005
        rep, _, _ = scan_of(cases(('READ-other-tenant', 'R1', {})))
        md = report.render_markdown(rep)
        self.assertIn('威脅清單中另有 11 個威脅未測試、12 個不支援，未測試與不支援都不代表安全（TK-THR-005、TK-RUN-007）。', md)
        self.assertIn('## 威脅清單與測試規劃', md)
        self.assertIn('- **威脅數**：24 個；已排程 1、未測試 11、不支援 12。', md)
        self.assertIn(f'| `THR:{OWNER_ITEM}:documents:update` | `{OWNER_ITEM}` v1 | `documents` | 修改 | 未測試 | no test was declared for it |', md)
        self.assertIn(f'| `THR:{TENANT_ITEM}:documents:read` | `{TENANT_ITEM}` v1 | `documents` | 讀取 | 已排程 | `R1` |', md)
        self.assertIn('| 不支援（需人工驗證） |', md)
        for t in rep['threats']:
            self.assertIn(t['state'], ('scheduled', 'untested', 'unsupported'))
            self.assertNotIn('passed', json.dumps(t))

    def test_a_run_whose_threats_are_all_scheduled_adds_nothing_to_its_note(self):
        rep, _, _ = scan_of(cases(('READ-other-tenant', 'R1', {})))
        rep['threats'] = [t for t in rep['threats'] if t['state'] == 'scheduled']
        rep['threat_summary'] = threats.summary(rep['threats'])
        self.assertNotIn('威脅清單中另有', report.render_markdown(rep))

    def test_a_threat_declared_only_as_an_allowed_case_is_untested(self):
        m = manifest('vulnerable')
        m['tests'] = [t for t in m['tests'] if t['test_id'] == 'SHARED-READ-other-tenant']
        rep, _, conversions = scan_of(m, scripted.World(attempt=(200, [{'title': 'MARK-A-ALICE-SHARED-TO-B'}])))
        self.assertEqual(conversions['SHARED-READ-other-tenant']['case_kind'], 'allowed')
        self.assertEqual((threat(rep, TENANT_ITEM, 'read')['state'], threat(rep, TENANT_ITEM, 'read')['reason']),
                         ('untested', 'only allowed cases were declared for it'))

    def test_a_run_blocked_before_the_list_was_read_has_no_threat_list_and_says_so(self):
        m = cases(('READ-other-tenant', 'R1', {}))
        del m['limits']
        rep = scan.run(m).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual((rep['threats'], rep['conversions'], rep['threat_summary']['total']), ([], [], 0))
        stage = next(s for s in rep['stages'] if s['stage'] == 'threat_planning')
        self.assertEqual(stage['status'], 'not_run')
        self.assertIn('no threat list was made', stage['reason'])
        package = {i['item']: i['status'] for i in rep['evidence_package']}
        self.assertEqual(package['threat_links'], 'missing')
        self.assertIn('未產生威脅清單', report.render_markdown(rep))


class ControlledConversion(unittest.TestCase):
    """TK-THR-004, TK-DAT-010: a declaration becomes a test only through the fixed checks; every conversion is
    recorded with its outcome, and each precondition taken away gives its own failure."""

    def test_a_declaration_that_passes_every_check_is_converted_and_traced_to_its_template_and_threat(self):
        rep, by_id, conversions = scan_of(cases(('READ-other-tenant', 'R1', {}), ('READ-same-tenant', 'S1', {})))
        c = conversions['R1']
        self.assertEqual((c['result'], c['reason'], c['template_id'], c['rule'], c['case_kind']),
                         ('converted', None, 'cross-user-read-v1', 'threat-authz-v1', 'denial'))
        self.assertEqual(c['threat_id'], f'THR:{TENANT_ITEM}:documents:read')
        # the six checks every declaration has held; the seventh is of a declaration listed for a candidate (#194)
        self.assertEqual(list(c['preconditions']), ['requirement_confirmed', 'target_in_scope', 'identities_and_data',
                                                    'template_applies', 'observable', 'limits_and_cleanup',
                                                    'candidate_confirmed'])
        self.assertEqual(list(c['preconditions'].values()), [True] * 6 + [None])
        self.assertNotIn('candidate', c)
        self.assertRegex(c['input_digest'], r'^sha256:[0-9a-f]{64}$')
        self.assertRegex(c['output_digest'], r'^sha256:[0-9a-f]{64}$')
        self.assertNotEqual(c['input_digest'], conversions['S1']['input_digest'])
        self.assertEqual(len(rep['conversions']), 2)  # one record per declaration
        self.assertEqual(by_id['R1']['template_id'], c['template_id'])  # the test is traceable to the template version

    def not_converted(self, m, test_id='R1'):
        """The conversion of a declaration that must not become a test: nothing is sent for it."""
        world = scripted.World(attempt=DENIED)
        prepare, _ = scripted.prepare_with(world)
        rep = scan.run(m, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        c = next(c for c in rep['conversions'] if c['declaration'] == test_id)
        record = next(e for e in rep['execution_records'] if e['test_id'] == test_id)
        self.assertNotIn(record['result'], ('passed', 'failed'))  # TK-THR-005: no made-up result
        self.assertEqual(record['evidence'], [])
        self.assertEqual((c['template_id'], c['output_digest']), (None, None))
        self.assertTrue(c['reason'])
        return rep, c

    def unmet(self, c):
        return [name for name, held in c['preconditions'].items() if held is False]

    def test_a_template_outside_the_allow_list_gives_no_test(self):
        # TK-THR-004 驗收: the template a model (or a person) suggests must be one of the verified ones.
        rep, c = self.not_converted(cases(('READ-other-tenant', 'R1', {'template_id': 'run-arbitrary-script-v1'}),
                                          ('READ-other-tenant', 'R2', {})))
        self.assertEqual((c['result'], self.unmet(c)), ('unsupported', ['template_applies']))
        self.assertIn('not an allow-listed test template', c['reason'])
        self.assertIsNone(c['threat_id'])
        self.assertEqual(threat(rep, TENANT_ITEM, 'read')['declarations'], ['R2'])

    def test_a_requirement_that_is_not_in_the_list_is_a_missing_precondition(self):
        _, c = self.not_converted(cases(('READ-other-tenant', 'R1', {'requirement_id': 'S2-NO-SUCH-CLAUSE@documents'}),
                                        ('READ-other-tenant', 'R2', {})))
        self.assertEqual((c['result'], self.unmet(c)), ('precondition_insufficient', ['requirement_confirmed']))

    def test_an_operation_outside_the_scope_is_a_missing_precondition(self):
        m = cases(('UPDATE-same-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {}))
        m['scope']['allowed_operations'] = ['GET']
        rep, c = self.not_converted(m)
        self.assertEqual((c['result'], self.unmet(c)), ('precondition_insufficient', ['target_in_scope']))
        self.assertIs(c['preconditions']['requirement_confirmed'], True)  # the checks before it held
        self.assertIsNone(c['preconditions']['limits_and_cleanup'])  # the ones after it were not reached
        self.assertEqual(threat(rep, OWNER_ITEM, 'update')['state'], 'untested')
        self.assertIn('R1: precondition_insufficient', threat(rep, OWNER_ITEM, 'update')['reason'])

    def test_an_identity_the_recipe_does_not_provide_is_a_missing_precondition(self):
        with tempfile.TemporaryDirectory() as d:
            def drop(recipe):
                drop_identity(recipe, 'other_tenant_user')
                recipe['health']['legit_operations'] = [o for o in recipe['health']['legit_operations']
                                                        if o['identity'] != 'other_tenant_user']
            m = manifest_for_recipe_change(d, drop)
            by_id = {t['test_id']: t for t in m['tests']}
            m['tests'] = [dict(by_id['READ-other-tenant'], test_id='R1'), dict(by_id['READ-same-tenant'], test_id='R2')]
            _, c = self.not_converted(m)
        self.assertEqual((c['result'], self.unmet(c)), ('precondition_insufficient', ['identities_and_data']))

    def test_a_write_that_cannot_be_cleaned_up_is_a_missing_precondition(self):
        with tempfile.TemporaryDirectory() as d:
            m = manifest_for_recipe_change(d, lambda r: r['snapshot_reset'].update(reset_scope='none'))
            by_id = {t['test_id']: t for t in m['tests']}
            m['tests'] = [dict(by_id['UPDATE-same-tenant'], test_id='R1'), dict(by_id['READ-other-tenant'], test_id='R2')]
            _, c = self.not_converted(m)
        self.assertEqual((c['result'], self.unmet(c)), ('precondition_insufficient', ['limits_and_cleanup']))

    def test_a_malformed_declaration_is_a_format_error(self):
        for change in ({'resource_ref': 'not a marker!'}, {'actor_ref': ''}, {'limits': 'fast'}, {'api_key': 'secret-key'}):
            with self.subTest(change=change):
                _, c = self.not_converted(cases(('READ-other-tenant', 'R1', change), ('READ-other-tenant', 'R2', {})))
                self.assertEqual((c['result'], self.unmet(c)), ('format_error', []))

    def test_a_declaration_with_an_unknown_field_is_refused_not_read_without_it(self):
        # TK-DAT-010 驗收: unknown fields are never ignored.
        for extra in ({'script': 'rm -rf /'}, {'expected': {'passed': True}}, {'approved': True}):
            with self.subTest(extra=extra):
                _, c = self.not_converted(cases(('READ-other-tenant', 'R1', extra), ('READ-other-tenant', 'R2', {})))
                self.assertEqual(c['result'], 'format_error')
                self.assertIn(f'unknown fields {sorted(extra)}', c['reason'])

    def test_the_declaration_fields_are_the_ones_the_templates_and_the_run_read(self):
        used = {'test_id', 'requirement_id', 'template_id', 'actor_ref', 'owner_ref', 'observation_ref', 'resource_ref',
                'control_ref', 'claimed_owner_id', 'tenant_id', 'api_key', 'limits', 'fault', 'fault_api_key',
                'candidate_group'}  # the last: the candidate group a declaration was listed for (#194)
        self.assertEqual(set(scan.DECLARATION_FIELDS), used)
        for t in manifest('vulnerable')['tests']:
            self.assertFalse(set(t) - used, t['test_id'])

    def test_the_markdown_lists_the_declarations_that_did_not_become_tests_with_the_reason(self):
        m = cases(('UPDATE-same-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {}))
        m['scope']['allowed_operations'] = ['GET']
        rep, _ = self.not_converted(m)
        md = report.render_markdown(rep)
        self.assertIn('- **測試宣告的轉換（TK-DAT-010）**：2 筆，其中 1 筆沒有轉成測試：', md)
        self.assertIn('  - `R1`：前置條件不足（目標在範圍內）；PATCH is not in scope.allowed_operations', md)

    def test_templates_cover_the_four_operations_on_documents_and_nothing_else(self):
        # a former-member template (#234) and the tenant move (#236) try the same operation on the same resource
        self.assertEqual(scan._threat_templates(),
                         {('documents', 'read'): ['cross-user-read-v1', 'former-member-read-v1'],
                          ('documents', 'update'): ['cross-user-update-v1', 'former-member-update-v1',
                                                    'tenant-move-v1'],
                          ('documents', 'delete'): ['cross-user-delete-v1', 'former-member-delete-v1'],
                          ('documents', 'create'): ['cross-user-create-v1']})


class TheReportIsCheckedAgainstItsThreatList(unittest.TestCase):
    def setUp(self):
        self.rep, _, _ = scan_of(cases(('READ-other-tenant', 'R1', {})))

    def refused(self, change, expect):
        doc = copy.deepcopy(self.rep)
        change(doc)
        self.assertTrue(any(expect in p for p in report.validate(doc)), report.validate(doc))

    def test_counts_that_do_not_match_the_list_are_refused(self):
        self.refused(lambda d: d['threat_summary'].update(untested=0), 'threat_summary')

    def test_a_conversion_naming_a_threat_that_is_not_listed_is_refused(self):
        self.refused(lambda d: d['conversions'][0].update(threat_id='THR:made-up'), 'not in the list')

    def test_a_threat_cannot_be_called_scheduled_without_a_converted_declaration_and_its_record(self):
        def schedule(d):
            t = next(t for t in d['threats'] if t['state'] == 'untested')
            t.update(state='scheduled', reason=None, declarations=['R9'])
            d['threat_summary'] = threats.summary(d['threats'])
        self.refused(schedule, 'are not its converted denial declarations')
        self.refused(lambda d: d['execution_records'].clear(), 'has no execution record')

    def test_a_threat_listed_twice_or_dropped_from_under_a_completed_stage_is_refused(self):
        self.refused(lambda d: d['threats'].append(copy.deepcopy(d['threats'][0])), 'listed twice')
        self.refused(lambda d: d.update(threats=[], conversions=[], threat_summary=threats.summary([])), 'threat_planning')

    def test_an_untested_threat_must_say_why_and_a_scheduled_one_must_name_its_tests(self):
        self.refused(lambda d: next(t for t in d['threats'] if t['state'] == 'untested').update(reason=None), 'threats')
        self.refused(lambda d: next(t for t in d['threats'] if t['state'] == 'scheduled').update(declarations=[]), 'threats')


class WhatAThreatFromTheModelIsRelatedTo(unittest.TestCase):
    """#190: threats.related() reads the confirmation item and the table, and nothing else."""

    def settled(self, *specs):
        return [{'threat_id': f'THR:{item_id}:{resource}:{op}', 'source': 'requirement', 'requirement_id': item_id,
                 'resource': resource, 'operation': op, 'declarations': list(tests)}
                for item_id, resource, op, tests in specs]

    def test_a_name_with_and_without_its_schema_is_one_table(self):
        listed = self.settled(('R1', 'documents', 'read', ['A']), ('R1', 'public.documents', 'update', ['B', 'A']),
                              ('R1', 'archive.documents', 'read', ['C']), ('R1', 'notes', 'read', ['D']),
                              ('R2', 'documents', 'read', ['E']))
        for resource in ('public.documents', 'documents'):
            with self.subTest(resource=resource):
                got = threats.related({'source': 'model', 'requirement_id': 'R1', 'resource': resource}, listed)
                self.assertEqual(got, (['THR:R1:documents:read', 'THR:R1:public.documents:update'], ['A', 'B']))
        self.assertEqual(threats.related({'source': 'model', 'requirement_id': 'R1', 'resource': 'archive.documents'}, listed),
                         (['THR:R1:archive.documents:read'], ['C']))

    def test_another_item_another_table_or_another_threat_from_the_model_is_not_related(self):
        listed = self.settled(('R1', 'documents', 'read', ['A'])) + [
            {'threat_id': 'THR-M:x', 'source': 'model', 'requirement_id': 'R1', 'resource': 'documents', 'declarations': ['Z']}]
        for item_id, resource in (('R9', 'documents'), ('R1', 'notes'), ('R1', 'Documents')):
            with self.subTest(item_id=item_id, resource=resource):
                self.assertEqual(threats.related({'requirement_id': item_id, 'resource': resource}, listed), ([], []))
        self.assertEqual(threats.related({'requirement_id': 'R1', 'resource': 'documents'}, listed),
                         (['THR:R1:documents:read'], ['A']))  # the other threat from the model and its Z are not read

    def test_a_threat_that_cannot_be_read_is_related_to_none(self):
        listed = self.settled(('R1', 'documents', 'read', ['A']))
        for threat in ({}, {'requirement_id': 'R1'}, {'requirement_id': 'R1', 'resource': None},
                       {'requirement_id': ['R1'], 'resource': 'documents'}):
            with self.subTest(threat=threat):
                self.assertEqual(threats.related(threat, listed + [None, 'x', {'source': 'requirement'}]), ([], []))


if __name__ == '__main__':
    unittest.main()
