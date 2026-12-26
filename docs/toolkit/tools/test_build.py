"""Tests for build.py, through its interface: check_docs(snapshot).

Run (from anywhere):
  python3 -I -m unittest discover -s docs/toolkit/tools -v
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402

REQ = '''#### {rid} {title}

- **等級**：{level}
- **條文**：條文內容。
- **驗收**：{accept}
- **v0.1**：{v0}
- **理由**：設計說明 §1
- **來源**：v1.4.5 新增
'''

SPEC = '''# 規格

> **版本**：v9.9.9（四份文件共用版本號）
> **修訂日期**：2026-01-01（臺灣時間）

### 0.4 版本

本文件 v9.9.9 表示設計文件的修訂；不代表工具包軟體已達 v9.9.9。

## 1. 條文

{reqs}
## 14. 驗收群組

<!-- BEGIN:AG_TABLE（產生） -->
舊內容
<!-- END:AG_TABLE -->

## 附錄 A

<!-- BEGIN:APPENDIX_A（產生） -->
舊內容
<!-- END:APPENDIX_A -->
'''

DEFAULT_REQS = [
    dict(rid='TK-AAA-001', title='第一條', level='須', accept='負向測試。', v0='必做（v0.1a）'),
    dict(rid='TK-AAA-002', title='第二條', level='宜', accept='—', v0='可延後'),
    dict(rid='TK-BBB-001', title='第三條', level='不得', accept='設定檢查。', v0='不適用'),
]

CONFIG = {
    'groups': [dict(id='AG-01', name='甲', condition='條件甲'), dict(id='AG-02', name='乙', condition='條件乙')],
    'area_default': {'AAA': 'AG-01', 'BBB': 'AG-01'},
    'overrides': {'AG-02': ['TK-AAA-002']},
    'area_names': {'AAA': '甲領域', 'BBB': '乙領域'},
}


def make(reqs=None, cfg=None, **files):
    """A minimal snapshot that passes every check; keyword args replace or add files.

    Keys use '__' for '/' and '_' for '.', e.g. docs__adr__0001_md.
    """
    reqs = DEFAULT_REQS if reqs is None else reqs
    snap = {
        build.SPEC: SPEC.format(reqs='\n'.join(REQ.format(**r) for r in reqs)),
        build.DESIGN: '# 設計說明\n\n> **版本**：v9.9.9\n> **修訂日期**：2026-01-01（臺灣時間）\n\n見 [R1]。\n\n- **[R1]** 參考資料。\n',
        build.REVIEW: '# 審查處置紀錄\n\n> **版本**：v9.9.9\n> **修訂日期**：2026-01-01（臺灣時間）\n',
        build.CONFIG: json.dumps(CONFIG if cfg is None else cfg, ensure_ascii=False),
    }
    for key, text in files.items():
        snap[key.replace('__', '/').replace('_md', '.md')] = text
    return snap


def regenerated(snap):
    """The snapshot with generated outputs brought up to date."""
    result = build.check_docs(snap)
    assert not result.problems, result.problems
    return {**snap, **result.updates}


def rules(snap):
    return {(p.rule, p.file) for p in build.check_docs(snap).problems}


class CleanSnapshot(unittest.TestCase):
    def test_fresh_snapshot_has_only_stale_outputs(self):
        result = build.check_docs(make())
        self.assertEqual(result.problems, [])
        self.assertEqual(set(result.updates), {build.SPEC, build.SCOPE})

    def test_regenerating_is_idempotent(self):
        result = build.check_docs(regenerated(make()))
        self.assertEqual((result.problems, result.updates), ([], {}))

    def test_counts(self):
        c = build.check_docs(make()).counts
        self.assertEqual((c['total'], c['必做'], c['可延後'], c['不適用']), (3, 1, 1, 1))
        self.assertEqual((c['必做（v0.1a）'], c['必做（v0.1b）']), (1, 0))
        self.assertEqual(c['v0.2'], 0)


def taken_up(v02, v0='可延後', after='v0.1'):
    """The default requirements with a v0.2 field on the second one, after the field named."""
    block = REQ.format(**{**DEFAULT_REQS[1], 'v0': v0})
    marker = {'v0.1': f'- **v0.1**：{v0}\n', '來源': '- **來源**：v1.4.5 新增\n'}[after]
    block = block.replace(marker, f'{marker}- **v0.2**：{v02}\n')
    spec = SPEC.format(reqs='\n'.join([REQ.format(**DEFAULT_REQS[0]), block, REQ.format(**DEFAULT_REQS[2])]))
    return {**make(), build.SPEC: spec}


class TheStageOfPrototypeV02(unittest.TestCase):
    """spec.md §0.3 (#189): a requirement v0.1 put off may say that v0.2 takes it up, in whole or in part."""

    def rules(self, snap):
        return [p.rule for p in build.check_docs(snap).problems]

    def test_a_requirement_put_off_may_be_taken_up_in_whole_or_in_part(self):
        for value in ('必做', '部分必做（數量上限與截斷計數）'):
            with self.subTest(value=value):
                snap = taken_up(value)
                self.assertEqual(self.rules(snap), [])
                done = regenerated(snap)
                self.assertEqual(build.check_docs(done).counts['v0.2'], 1)
                self.assertIn(f'| `TK-AAA-002` | 第二條 | 宜 | AG-02 乙 | 可延後 | {value} |', done[build.SPEC])
                self.assertIn('| `TK-AAA-001` | 第一條 | 須 | AG-01 甲 | 必做（v0.1a） | — |', done[build.SPEC])
                # the scope of v0.1 says what v0.1 does: it still lists the requirement as put off
                self.assertIn('| `AAA` 甲領域 | `AAA-001` | — | `AAA-002` | — |', done[build.SCOPE])

    def test_a_value_that_is_neither_or_a_part_that_is_not_said_is_refused(self):
        for value in ('可延後', '必做（v0.2）', '部分必做', '部分必做（）', '部分必做（ ）', '部分必做(半形括號)', ''):
            with self.subTest(value=value):
                self.assertEqual(self.rules(taken_up(value)), ['invalid-v02'])

    def test_only_a_requirement_v01_put_off_is_taken_up(self):
        for v0 in ('必做（v0.1a）', '必做（v0.1b）', '不適用'):
            with self.subTest(v0=v0):
                self.assertEqual(self.rules(taken_up('必做', v0=v0)), ['v02-not-deferred'])

    def test_the_field_comes_right_after_v01(self):
        self.assertEqual(self.rules(taken_up('必做', after='來源')), ['v02-misplaced'])

    def test_a_requirement_without_the_field_is_as_before(self):
        self.assertEqual(self.rules(make()), [])


class Generation(unittest.TestCase):
    def setUp(self):
        self.snap = regenerated(make())
        self.spec = self.snap[build.SPEC]

    def test_group_table_uses_area_default_and_overrides(self):
        self.assertIn('| AG-01 | 甲 | 條件甲 | `TK-AAA-001`、`TK-BBB-001` |', self.spec)
        self.assertIn('| AG-02 | 乙 | 條件乙 | `TK-AAA-002` |', self.spec)

    def test_appendix_lists_every_requirement(self):
        self.assertIn('| `TK-AAA-002` | 第二條 | 宜 | AG-02 乙 | 可延後 |', self.spec)
        self.assertNotIn('舊內容', self.spec)

    def test_scope_doc(self):
        scope = self.snap[build.SCOPE]
        self.assertIn('> **版本**：v9.9.9', scope)
        self.assertIn('共 3 條：必做 1 條（v0.1a 1 條、v0.1b 0 條）、可延後 1 條、不適用 1 條。', scope)
        self.assertIn('| `AAA` 甲領域 | `AAA-001` | — | `AAA-002` | — |', scope)


class RequirementBlocks(unittest.TestCase):
    def with_req(self, **change):
        return make([dict(DEFAULT_REQS[0], **change)] + DEFAULT_REQS[1:])

    def test_missing_field(self):
        snap = make()
        snap[build.SPEC] = snap[build.SPEC].replace('- **理由**：設計說明 §1\n', '', 1)
        self.assertEqual(rules(snap), {('missing-field', build.SPEC)})

    def test_empty_field(self):
        self.assertEqual(rules(self.with_req(accept='')), {('empty-field', build.SPEC)})

    def test_statement_may_continue_on_indented_lines(self):
        snap = make()
        snap[build.SPEC] = snap[build.SPEC].replace('- **條文**：條文內容。', '- **條文**：\n  - 第一點', 1)
        self.assertEqual(rules(snap), set())

    def test_invalid_level(self):
        self.assertEqual(rules(self.with_req(level='應')), {('invalid-level', build.SPEC)})

    def test_invalid_v01(self):
        self.assertEqual(rules(self.with_req(v0='之後')), {('invalid-v01', build.SPEC)})

    def test_must_do_names_its_stage(self):
        # spec.md §0.3: a must-do requirement says which stage of v0.1 accepts it.
        self.assertEqual(rules(self.with_req(v0='必做')), {('invalid-v01', build.SPEC)})
        self.assertEqual(rules(self.with_req(v0='必做（v0.1c）')), {('invalid-v01', build.SPEC)})
        for stage in ('必做（v0.1a）', '必做（v0.1b）'):
            with self.subTest(stage=stage):
                self.assertEqual(rules(self.with_req(v0=stage)), set())

    def test_must_requirement_needs_acceptance(self):
        self.assertEqual(rules(self.with_req(accept='—')), {('missing-acceptance', build.SPEC)})

    def test_no_requirements(self):
        self.assertEqual(rules(make([])), {('no-requirements', build.SPEC)})

    def test_parse_problems_are_all_reported_and_stop_later_stages(self):
        reqs = [dict(r, level='應') for r in DEFAULT_REQS]
        snap = make(reqs, GLOSSARY_md='TK-ZZZ-001')  # a later-stage problem, not reported
        problems = build.check_docs(snap).problems
        self.assertEqual([p.rule for p in problems], ['invalid-level'] * 3)

    def test_duplicate_id(self):
        snap = make(DEFAULT_REQS + [DEFAULT_REQS[0]])
        self.assertIn(('duplicate-id', build.SPEC), rules(snap))

    def test_numbering_gap(self):
        snap = make(DEFAULT_REQS + [dict(DEFAULT_REQS[0], rid='TK-AAA-004')])
        self.assertEqual(rules(snap), {('numbering-gap', build.SPEC)})


class Config(unittest.TestCase):
    def cfg(self, **change):
        return dict(CONFIG, **change)

    def test_missing_config(self):
        snap = make()
        del snap[build.CONFIG]
        self.assertEqual(rules(snap), {('missing-file', build.CONFIG)})

    def test_invalid_json(self):
        snap = make()
        snap[build.CONFIG] = '{'
        self.assertEqual(rules(snap), {('invalid-config', build.CONFIG)})

    def test_area_without_default_or_name(self):
        snap = make(cfg=self.cfg(area_default={'AAA': 'AG-01'}, area_names={'AAA': '甲領域'}))
        problems = build.check_docs(snap).problems
        self.assertEqual([p.rule for p in problems], ['area-not-configured'] * 2)

    def test_unknown_group(self):
        snap = make(cfg=self.cfg(area_default={'AAA': 'AG-09', 'BBB': 'AG-01'}))
        self.assertEqual(rules(snap), {('unknown-group', build.CONFIG)})

    def test_unknown_requirement_in_overrides(self):
        snap = make(cfg=self.cfg(overrides={'AG-02': ['TK-AAA-002', 'TK-AAA-009']}))
        self.assertEqual(rules(snap), {('unknown-requirement', build.CONFIG)})

    def test_requirement_in_two_overrides(self):
        snap = make(cfg=self.cfg(overrides={'AG-01': ['TK-AAA-002'], 'AG-02': ['TK-AAA-002']}))
        self.assertEqual(rules(snap), {('duplicate-override', build.CONFIG)})

    def test_group_without_members(self):
        snap = make(cfg=self.cfg(overrides={}))
        self.assertEqual(rules(snap), {('empty-group', build.CONFIG)})


class CrossReferences(unittest.TestCase):
    def test_dangling_ref_in_spec(self):
        snap = make()
        snap[build.SPEC] += '\n見 TK-AAA-009。\n'
        self.assertEqual(rules(snap), {('dangling-ref', build.SPEC)})

    def test_dangling_ref_in_other_docs(self):
        snap = make(GLOSSARY_md='TK-AAA-009', docs__adr__0001_md='TK-AAA-009', docs__research__note_md='TK-ZZZ-001')
        self.assertEqual(rules(snap), {('dangling-ref', 'GLOSSARY.md'), ('dangling-ref', 'docs/adr/0001.md'),
                                       ('dangling-ref', 'docs/research/note.md')})

    def test_refs_outside_the_doc_set_are_ignored(self):
        self.assertEqual(rules(make(scratch__x_md='TK-ZZZ-001', docs__adr__old__x_md='TK-ZZZ-001')), set())

    def test_r_defined_twice(self):
        snap = make()
        snap[build.DESIGN] += '- **[R1]** 重複。\n'
        self.assertEqual(rules(snap), {('r-duplicate', build.DESIGN)})

    def test_r_numbering_gap(self):
        snap = make()
        snap[build.DESIGN] += '- **[R3]** 跳號。\n'
        self.assertEqual(rules(snap), {('r-gap', build.DESIGN)})

    def test_r_undefined(self):
        snap = make()
        snap[build.REVIEW] += '見 [R2]。\n'
        self.assertEqual(rules(snap), {('r-undefined', build.REVIEW)})

    def test_all_stage_two_problems_are_reported_together(self):
        snap = make(GLOSSARY_md='TK-AAA-009')
        snap[build.REVIEW] = snap[build.REVIEW].replace('v9.9.9', 'v9.9.8') + '見 [R2]。\n'
        self.assertEqual(rules(snap), {('dangling-ref', 'GLOSSARY.md'), ('r-undefined', build.REVIEW),
                                       ('version-mismatch', '')})


class DefinitionReferences(unittest.TestCase):
    """〈定義：〇〇〉 references must name an existing '### 定義：〇〇' section of spec.md."""

    def with_definition(self, **files):
        snap = make(**files)
        snap[build.SPEC] = snap[build.SPEC].replace('## 1. 條文', '### 定義：測試結果\n\n表。\n\n## 1. 條文')
        return snap

    def test_reference_to_an_existing_definition_passes(self):
        snap = self.with_definition(GLOSSARY_md='見〈定義：測試結果〉。')
        snap['toolkit/scan.py'] = '"""依〈定義：測試結果〉。"""\n'
        self.assertEqual(rules(snap), set())

    def test_dangling_def_in_spec(self):
        snap = self.with_definition()
        snap[build.SPEC] += '\n依〈定義：不存在〉。\n'
        self.assertEqual(rules(snap), {('dangling-def', build.SPEC)})

    def test_dangling_def_in_docs_code_and_schemas(self):
        snap = self.with_definition(GLOSSARY_md='〈定義：測試結果之外〉', CODING_STANDARDS_md='〈定義：不存在〉',
                                    docs__agents__domain_md='〈定義：不存在〉')
        snap['toolkit/tests/test_report.py'] = '# 〈定義：核心資料物件〉\n'
        snap['toolkit/schemas/report-v1.json'] = '{"description": "〈定義：不存在〉"}'
        self.assertEqual(rules(snap), {('dangling-def', 'GLOSSARY.md'), ('dangling-def', 'CODING_STANDARDS.md'),
                                       ('dangling-def', 'docs/agents/domain.md'),
                                       ('dangling-def', 'toolkit/tests/test_report.py'),
                                       ('dangling-def', 'toolkit/schemas/report-v1.json')})

    def test_placeholder_name_is_ignored(self):
        self.assertEqual(rules(self.with_definition(GLOSSARY_md='以〈定義：〇〇〉引用。')), set())

    def test_refs_outside_the_checked_files_are_ignored(self):
        snap = self.with_definition(scratch__x_md='〈定義：不存在〉')
        snap['samples/object-authz/app.py'] = '# 〈定義：不存在〉\n'
        self.assertEqual(rules(snap), set())


class Versions(unittest.TestCase):
    def test_header_missing(self):
        snap = make()
        snap[build.REVIEW] = '# 審查處置紀錄\n'
        self.assertEqual(rules(snap), {('header-missing', build.REVIEW)})

    def test_versions_disagree(self):
        snap = make()
        snap[build.DESIGN] = snap[build.DESIGN].replace('v9.9.9', 'v9.9.8')
        self.assertEqual(rules(snap), {('version-mismatch', '')})

    def test_version_sentence(self):
        snap = make()
        snap[build.SPEC] = snap[build.SPEC].replace('已達 v9.9.9', '已達 v9.9.8')
        self.assertEqual(rules(snap), {('version-sentence', build.SPEC)})

    def test_scope_doc_follows_spec_version(self):
        snap = regenerated(make())
        for f in build.VERSIONED:
            snap[f] = snap[f].replace('v9.9.9', 'v9.9.10')
        self.assertEqual(set(build.check_docs(snap).updates), {build.SCOPE})


class Bump(unittest.TestCase):
    """bump(): a new revision's version and date, then the regenerated outputs."""

    def bumped(self, version='v9.9.10', date='2026-02-03', snap=None):
        return build.bump(regenerated(make()) if snap is None else snap, version, date)

    def test_bump_sets_every_header_and_the_version_sentence(self):
        result = self.bumped()
        self.assertEqual(result.problems, [])
        self.assertEqual(set(result.updates), {build.SPEC, build.DESIGN, build.REVIEW, build.SCOPE})
        for f in (build.SPEC, build.DESIGN, build.REVIEW, build.SCOPE):
            with self.subTest(file=f):
                text = result.updates[f]
                self.assertIn('> **版本**：v9.9.10', text)
                self.assertIn('> **修訂日期**：2026-02-03（臺灣時間）', text)
                self.assertNotIn('v9.9.9', text)
        self.assertIn('本文件 v9.9.10 表示設計文件的修訂；不代表工具包軟體已達 v9.9.10。', result.updates[build.SPEC])
        after = build.check_docs({**regenerated(make()), **result.updates})
        self.assertEqual((after.problems, after.updates), ([], {}))

    def test_bump_compares_versions_numerically(self):
        self.assertEqual(self.bumped(version='v10.0.0').problems, [])

    def test_version_must_be_well_formed(self):
        for version in ('1.4.14', 'v1.4', 'v1.4.14a', ''):
            with self.subTest(version=version):
                result = self.bumped(version=version)
                self.assertEqual({p.rule for p in result.problems}, {'bump-version'})
                self.assertEqual(result.updates, {})

    def test_version_must_be_newer(self):
        for version in ('v9.9.9', 'v9.9.8', 'v9.8.10'):
            with self.subTest(version=version):
                self.assertEqual({p.rule for p in self.bumped(version=version).problems}, {'bump-version'})

    def test_date_must_be_a_real_date(self):
        for date in ('2026-2-3', '2026-02-30', '', '2026/02/03'):
            with self.subTest(date=date):
                self.assertEqual({p.rule for p in self.bumped(date=date).problems}, {'bump-date'})

    def test_a_missing_date_header_stops_the_bump(self):
        snap = regenerated(make())
        snap[build.REVIEW] = '# 審查處置紀錄\n\n> **版本**：v9.9.9\n'
        result = self.bumped(snap=snap)
        self.assertEqual({(p.rule, p.file) for p in result.problems}, {('header-missing', build.REVIEW)})
        self.assertEqual(result.updates, {})

    def test_a_snapshot_that_fails_the_check_is_not_bumped(self):
        snap = regenerated(make())
        snap[build.DESIGN] = snap[build.DESIGN].replace('v9.9.9', 'v9.9.8')
        self.assertEqual({p.rule for p in self.bumped(snap=snap).problems}, {'version-mismatch'})

    def test_command_line_writes_the_bump(self):
        import contextlib, io, tempfile
        with tempfile.TemporaryDirectory() as d:
            for path, text in regenerated(make()).items():
                Path(d, path).parent.mkdir(parents=True, exist_ok=True)
                Path(d, path).write_text(text, encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(build.main(['--bump', 'v9.9.10', '--date', '2026-02-03'], repo=Path(d)), 0)
            self.assertIn('v9.9.10', Path(d, build.DESIGN).read_text(encoding='utf-8'))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(build.main(['--bump', 'v9.9.11', '--check'], repo=Path(d)), 2)
                self.assertEqual(build.main(['--bump', 'v9.9.11', '--date'], repo=Path(d)), 2)
            self.assertIn('[bump-check]', err.getvalue())
            self.assertIn('[bump-date]', err.getvalue())
            self.assertIn('v9.9.10', Path(d, build.DESIGN).read_text(encoding='utf-8'))


LOG = ('\n## 4. 修訂紀錄\n\n| 版本 | 日期 | 內容 |\n| --- | --- | --- |\n| v9.9.8 | 2026-01-01 | 初版。 |\n'
       '| v9.9.9 | 2026-01-02 | 改了乙。 |\n\n## 5. 其他\n\n| v9.9.10 | 這一列不是修訂紀錄 |\n')


def with_log(snap, log=LOG):
    return {**snap, build.REVIEW: snap[build.REVIEW] + log}


def write_snapshot(directory, snap):
    for path, text in snap.items():
        Path(directory, path).parent.mkdir(parents=True, exist_ok=True)
        Path(directory, path).write_text(text, encoding='utf-8', newline='')


def run_cli(*argv):
    """build.main over argv, as (exit code, stdout, stderr).

    The default repository is an empty throwaway directory, never the real one: a command whose --repo is
    ignored (or missing) then finds nothing to read and nothing worth writing, instead of changing this repo.
    """
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as empty, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = build.main(list(argv), repo=Path(empty))
    return code, out.getvalue(), err.getvalue()


class BumpNote(unittest.TestCase):
    """bump(..., note=): the revision-log row for the new version, written together with the version."""

    def setUp(self):
        self.snap = with_log(regenerated(make()))

    def bumped(self, note='改了甲。', snap=None, version='v9.9.10'):
        return build.bump(self.snap if snap is None else snap, version, '2026-02-03', note=note)

    def test_the_row_is_appended_to_the_end_of_chapter_4(self):
        result = self.bumped()
        self.assertEqual(result.problems, [])
        log = result.updates[build.REVIEW]
        self.assertIn('| v9.9.9 | 2026-01-02 | 改了乙。 |\n| v9.9.10 | 2026-02-03 | 改了甲。 |\n\n## 5. 其他', log)
        self.assertEqual(log.count('| v9.9.10 | 2026-02-03 |'), 1)
        self.assertIn('| v9.9.10 | 這一列不是修訂紀錄 |', log)

    def test_the_bump_with_a_note_satisfies_the_version_rule(self):
        result = self.bumped()
        new = {**self.snap, **result.updates}
        self.assertEqual(build.check_revision(['GLOSSARY.md'], self.snap, new), [])
        self.assertEqual(build.check_docs(new).problems, [])

    def test_without_a_note_no_row_is_written(self):
        result = self.bumped(note=None)
        self.assertEqual(result.problems, [])
        self.assertNotIn('| v9.9.10 | 2026-02-03 |', result.updates[build.REVIEW])
        self.assertEqual([p.rule for p in build.check_revision(['GLOSSARY.md'], self.snap, {**self.snap, **result.updates})],
                         ['revision-log'])

    def test_a_pipe_in_the_note_does_not_break_the_table(self):
        row = [line for line in self.bumped(note='a|b').updates[build.REVIEW].splitlines() if line.startswith('| v9.9.10 | 2026')]
        self.assertEqual(row, ['| v9.9.10 | 2026-02-03 | a\\|b |'])

    def test_a_note_must_be_one_non_empty_line(self):
        for note in ('', '   ', '第一行\n第二行'):
            with self.subTest(note=note):
                result = self.bumped(note=note)
                self.assertEqual({p.rule for p in result.problems}, {'bump-note'})
                self.assertEqual(result.updates, {})

    def test_chapter_4_must_exist_and_have_rows(self):
        for log in ('', '\n## 4. 修訂紀錄\n\n（尚無）\n\n## 5. 其他\n'):
            with self.subTest(log=log):
                result = self.bumped(snap=with_log(regenerated(make()), log))
                self.assertEqual({(p.rule, p.file) for p in result.problems}, {('bump-note', build.REVIEW)})
                self.assertEqual(result.updates, {})

    def test_a_version_that_already_has_a_row_is_refused(self):
        snap = with_log(regenerated(make()), LOG.replace('| v9.9.9 |', '| v9.9.10 |'))
        result = self.bumped(snap=snap)
        self.assertEqual({p.rule for p in result.problems}, {'bump-note'})
        self.assertEqual(result.updates, {})

    def test_command_line_writes_the_row(self):
        with tempfile.TemporaryDirectory() as d:
            write_snapshot(d, self.snap)
            code, out, err = run_cli('--bump', 'v9.9.10', '--date', '2026-02-03', '--note', '改了甲。', '--repo', d)
            self.assertEqual((code, err), (0, ''))
            self.assertIn('| v9.9.10 | 2026-02-03 | 改了甲。 |', Path(d, build.REVIEW).read_text(encoding='utf-8'))

    def test_command_line_refuses_a_note_without_a_bump_or_without_a_value(self):
        with tempfile.TemporaryDirectory() as d:
            write_snapshot(d, self.snap)
            for argv in (['--note', 'x', '--repo', d], ['--bump', 'v9.9.10', '--note', '--repo', d]):
                with self.subTest(argv=argv):
                    code, out, err = run_cli(*argv)
                    self.assertEqual(code, 2)
                    self.assertIn('[bump-note]', err)
            self.assertNotIn('v9.9.10', Path(d, build.SPEC).read_text(encoding='utf-8'))


class CommandLine(unittest.TestCase):
    """An argument the script does not know never falls through to the default mode, which writes."""

    WRONG = (['--chek'], ['--check', 'extra'], ['docs'], ['--check', '--check'], ['--check', '--check-staged'],
             ['--check-staged', '--check-commits', 'abc'], ['--date', '2026-01-01'], ['--check', '--date', '2026-01-01'],
             ['--fallback', 'origin/main'], ['--check', '--fallback', 'origin/main'], ['--bump', 'v9.9.10', 'more'],
             ['-h'], ['--help'])
    RIGHT = ([], ['--check'], ['--check-staged'], ['--bump', 'v9.9.10'], ['--bump', 'v9.9.10', '--date', '2026-01-02'],
             ['--bump', 'v9.9.10', '--note', 'what changed'], ['--check-commits', 'abc', '--fallback', 'origin/main'],
             ['--check-commits', '', '--fallback', 'origin/main'], ['--check-commits', '--fallback', 'origin/main'],
             ['--check', '--repo', '/somewhere'], ['--repo', '/somewhere', '--check-staged'])

    def test_a_wrong_command_line_is_named(self):
        for argv in self.WRONG:
            with self.subTest(argv=argv):
                self.assertIsNotNone(build.usage_problem(argv))

    def test_every_documented_command_line_is_accepted(self):
        for argv in self.RIGHT:
            with self.subTest(argv=argv):
                self.assertIsNone(build.usage_problem(argv))

    def test_the_rules_two_mistakes_already_had_keep_their_names(self):
        self.assertEqual(build.usage_problem(['--bump', 'v9.9.10', '--check'])[0], 'bump-check')
        self.assertEqual(build.usage_problem(['--note', 'x'])[0], 'bump-note')

    def test_a_mistyped_flag_fails_with_status_2_and_writes_nothing(self):
        stale = make()  # its generated outputs are out of date: the default mode would rewrite them
        for argv in (['--chek'], ['--check', 'extra'], ['--date', '2026-01-01']):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as d:
                write_snapshot(d, stale)
                code, out, err = run_cli(*argv, '--repo', d)
                self.assertEqual((code, out), (2, ''))
                self.assertIn('[usage]', err)
                self.assertEqual(build.load_snapshot(Path(d)), stale)

    def test_the_default_mode_still_rewrites_stale_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            write_snapshot(d, make())
            code, out, err = run_cli('--repo', d)
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(build.load_snapshot(Path(d)), regenerated(make()))


class RepoOption(unittest.TestCase):
    """--repo PATH: which repository the command line works on, instead of the one the script lives in."""

    def test_check_works_on_the_given_repository(self):
        broken = regenerated(make())
        broken[build.DESIGN] = broken[build.DESIGN].replace('v9.9.9', 'v9.9.8')
        with tempfile.TemporaryDirectory() as d:
            write_snapshot(d, broken)
            code, out, err = run_cli('--check', '--repo', d)
        self.assertEqual(code, 2)
        self.assertIn('[version-mismatch]', err)

    def test_a_clean_given_repository_passes(self):
        with tempfile.TemporaryDirectory() as d:
            write_snapshot(d, regenerated(make()))
            code, out, err = run_cli('--check', '--repo', d)
        self.assertEqual((code, err), (0, ''))
        self.assertIn('3 requirements', out)

    def test_the_option_needs_a_directory_that_exists(self):
        for argv in (['--check', '--repo'], ['--check', '--repo', '/nonexistent/maz']):
            with self.subTest(argv=argv):
                code, out, err = run_cli(*argv)
                self.assertEqual(code, 2)
                self.assertIn('[repo-option]', err)


HOOKS_WARNING = ('warning: core.hooksPath is not .githooks; the pre-commit check does not run in this clone '
                 '(enable it once: git config core.hooksPath .githooks)')


class HooksWarning(unittest.TestCase):
    """hooks_warning(configured): the line --check prints when the pre-commit hook is not switched on."""

    def test_the_repository_hooks_directory_needs_no_warning(self):
        for configured in ('.githooks', '.githooks/'):
            with self.subTest(configured=configured):
                self.assertIsNone(build.hooks_warning(configured))

    def test_anything_else_is_warned_about(self):
        for configured in (None, '', '.githooks2', '/tmp/other', 'hooks', '.git/hooks'):
            with self.subTest(configured=configured):
                self.assertEqual(build.hooks_warning(configured), HOOKS_WARNING)


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class HooksWarningOnTheCommandLine(unittest.TestCase):
    """--check over a throwaway git repository (--repo), with the environment under the test's control."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        write_snapshot(self.dir.name, regenerated(make()))
        subprocess.run(['git', '-C', self.dir.name, 'init', '-q'], check=True)
        subprocess.run(['git', '-C', self.dir.name, 'add', '-A'], check=True)  # a clone is read as git tracks it
        env = unittest.mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('GITHUB_ACTIONS', None)

    def hooks_path(self, value):
        subprocess.run(['git', '-C', self.dir.name, 'config', 'core.hooksPath', value], check=True)

    def test_an_unset_hooks_path_warns_on_standard_error_only(self):
        code, out, err = run_cli('--check', '--repo', self.dir.name)
        self.assertEqual(code, 0)
        self.assertIn('ok: 3 requirements', out)
        self.assertNotIn('warning', out)
        self.assertEqual(err, HOOKS_WARNING + '\n')

    def test_the_warning_does_not_change_the_exit_code_of_a_failing_check(self):
        Path(self.dir.name, build.DESIGN).write_text('> **版本**：v9.9.8\n', encoding='utf-8')
        code, out, err = run_cli('--check', '--repo', self.dir.name)
        self.assertEqual(code, 2)
        self.assertIn(HOOKS_WARNING, err)
        self.assertIn('[', err.replace(HOOKS_WARNING, ''))

    def test_the_repository_hooks_directory_gives_no_warning(self):
        self.hooks_path('.githooks')
        self.assertEqual(run_cli('--check', '--repo', self.dir.name)[2], '')

    def test_a_github_actions_run_gives_no_warning(self):
        os.environ['GITHUB_ACTIONS'] = 'true'
        self.assertEqual(run_cli('--check', '--repo', self.dir.name)[2], '')

    def test_a_directory_that_is_not_a_git_clone_gives_no_warning(self):
        with tempfile.TemporaryDirectory() as plain:
            write_snapshot(plain, regenerated(make()))
            code, out, err = run_cli('--check', '--repo', plain)
        self.assertEqual((code, err), (0, ''))

    def test_other_modes_do_not_warn(self):
        for argv in (['--bump', 'v9.9.10', '--date', '2026-02-03', '--note', 'x'], []):
            with self.subTest(argv=argv):
                self.assertNotIn('warning', run_cli(*argv, '--repo', self.dir.name)[2])


class LineEndings(unittest.TestCase):
    def test_cr_in_doc_set(self):
        snap = make(AGENTS_md='a\r\nb\n')
        self.assertEqual(rules(snap), {('crlf', '')})

    def test_cr_outside_doc_set_is_ignored(self):
        self.assertEqual(rules(make(scratch__x_md='a\r\n')), set())

    def test_the_readme_the_agent_definitions_and_the_tool_scripts_use_lf(self):
        for path in ('README.md', '.claude/agents/reviewer.md', 'toolkit/tools/run-env-tests.sh'):
            with self.subTest(path=path):
                self.assertEqual(rules({**make(), path: 'a\nb\n'}), set())
                self.assertEqual(rules({**make(), path: 'a\r\nb\n'}), {('crlf', '')})

    def test_a_script_or_a_note_elsewhere_is_not_in_the_set(self):
        for path in ('samples/a/run.sh', '.claude/agents/notes.txt', 'samples/README.md'):
            with self.subTest(path=path):
                self.assertEqual(rules({**make(), path: 'a\r\nb\n'}), set())


class RustCrates(unittest.TestCase):
    """ADR-0003: every crate root forbids unsafe code."""

    def test_a_crate_root_that_forbids_unsafe_passes(self):
        for path in ('rust/maz-x/src/main.rs', 'rust/maz-x/src/lib.rs'):
            with self.subTest(path=path):
                self.assertEqual(rules({**make(), path: '#![forbid(unsafe_code)]\n//! A crate.\nfn main() {}\n'}), set())
        # a doc comment or an attribute before it is still the crate's own declaration
        self.assertEqual(rules({**make(), 'rust/maz-x/src/main.rs': '//! A crate.\n#![forbid(unsafe_code)]\n'}), set())

    def test_a_crate_root_without_it_is_a_problem(self):
        for name, text in (('missing', '//! A crate.\nfn main() {}\n'), ('only denied', '#![deny(unsafe_code)]\n'),
                           ('commented out', '// #![forbid(unsafe_code)]\nfn main() {}\n'),
                           ('in a string', 'const A: &str = "#![forbid(unsafe_code)]";\n'), ('empty', '')):
            with self.subTest(name):
                self.assertEqual(rules({**make(), 'rust/maz-x/src/main.rs': text}), {('unsafe-allowed', 'rust/maz-x/src/main.rs')})

    def test_other_rust_files_are_not_crate_roots(self):
        for path in ('rust/maz-x/src/scan.rs', 'rust/maz-x/tests/main.rs', 'rust/maz-x/src/bin/main.rs',
                     'samples/a/src/main.rs', 'rust/target/debug/src/main.rs.d'):
            with self.subTest(path=path):
                self.assertEqual(rules({**make(), path: 'fn helper() {}\n'}), set())


WORKFLOW = '''name: w
on: [push]
jobs:
  j:
    runs-on: ubuntu-26.04
    steps:
      - uses: {used}
      - name: n
        uses: {used}
'''
COMMIT = 'a' * 40


class ToolsTheChecksRun(unittest.TestCase):
    """CODING_STANDARDS rule 19: a script of this repository that a workflow or a hook runs is under the version
    rule, so that it cannot be changed to pass everything without a record."""
    RUN = '      - run: {command}\n'

    def problems(self, command, path='.github/workflows/w.yml'):
        text = WORKFLOW.format(used=f'actions/checkout@{COMMIT}') + self.RUN.format(command=command)
        return [(p.rule, p.file) for p in build.check_docs({**make(), path: text}).problems]

    def test_a_tool_under_the_version_rule_passes(self):
        for command in ('python3 -I toolkit/tools/check_docker_engine.py', 'toolkit/tools/fetch-supabase-cli.sh "$X"',
                        'python3 -I docs/toolkit/tools/build.py --check', 'echo toolkit/tools/check_rust_toolchain.py'):
            with self.subTest(command=command):
                self.assertEqual(self.problems(command), [])

    def test_a_tool_the_rule_does_not_cover_is_a_problem_and_is_named(self):
        for command in ('python3 -I toolkit/tools/new_check.py', 'sh scripts/verify.sh', 'bash rust/check.sh'):
            for path in ('.github/workflows/w.yml', '.githooks/pre-commit'):
                with self.subTest(command=command, path=path):
                    self.assertEqual(self.problems(command, path), [('ci-tool-unversioned', path)])

    def test_tests_found_by_directory_and_files_that_are_no_scripts_are_not_named(self):
        for command in ('python3 -I -m unittest discover -s toolkit/tests -t .', 'cat toolkit/support-matrix.json',
                        'cargo test --manifest-path rust/Cargo.toml'):
            with self.subTest(command=command):
                self.assertEqual(self.problems(command), [])


class WorkflowActions(unittest.TestCase):
    """TK-SUP-002: an action is named by a commit, not by a tag or branch."""

    def workflow(self, used, path='.github/workflows/w.yml'):
        return rules({**make(), path: WORKFLOW.format(used=used)})

    def test_an_action_pinned_to_a_commit_passes(self):
        for used in (f'actions/checkout@{COMMIT}', f'actions/checkout@{COMMIT}  # v4.4.0', f'"owner/repo/path@{COMMIT}"',
                     './.github/actions/local', 'docker://busybox@sha256:' + 'b' * 64):
            with self.subTest(used=used):
                self.assertEqual(self.workflow(used), set())
        self.assertEqual(self.workflow(f'actions/checkout@{COMMIT}', '.github/workflows/w.yaml'), set())

    def test_an_action_named_by_a_tag_a_branch_or_a_short_commit_is_a_problem(self):
        for used in ('docker://busybox:latest', 'docker://busybox@sha256:abcd', 'actions/checkout@v4', 'actions/checkout@main', 'actions/checkout', f'actions/checkout@{COMMIT[:7]}',
                     f'actions/checkout@{COMMIT.upper()}', f'actions/checkout@{COMMIT}0'):
            with self.subTest(used=used):
                problems = [p for p in build.check_docs({**make(), '.github/workflows/w.yml': WORKFLOW.format(used=used)}).problems]
                self.assertEqual([(p.rule, p.file) for p in problems], [('action-unpinned', '.github/workflows/w.yml')] * 2)
                self.assertIn(used, problems[0].message)

    def test_every_way_yaml_writes_the_key_is_checked(self):
        # a flow mapping, a quoted key and a space before the colon named an action no check looked at
        for step in ('- {{uses: {used}}}', '- {{name: a, uses: {used}}}', '- name: a\n        "uses": {used}',
                     "- 'uses': {used}", '- uses : {used}', '- {{uses: "{used}", with: {{a: 1}}}}'):
            with self.subTest(step=step):
                text = WORKFLOW.split('      - uses:')[0] + '      ' + step + '\n'
                for used, wanted in (('actions/checkout@v4', [('action-unpinned', '.github/workflows/w.yml')]),
                                     (f'actions/checkout@{COMMIT}', [])):
                    problems = build.check_docs({**make(), '.github/workflows/w.yml': text.format(used=used)}).problems
                    self.assertEqual([(p.rule, p.file) for p in problems], wanted, used)

    def test_a_value_not_on_the_line_of_its_key_cannot_be_checked_and_is_a_problem(self):
        for value in ('>-\n          actions/checkout@' + COMMIT, '|\n          actions/checkout@' + COMMIT, ''):
            with self.subTest(value=value):
                text = WORKFLOW.split('      - uses:')[0] + '      - uses: ' + value + '\n'
                problems = build.check_docs({**make(), '.github/workflows/w.yml': text}).problems
                self.assertEqual([p.rule for p in problems], ['action-unpinned'])
                self.assertIn('not on the same line', problems[0].message)

    def test_text_that_only_mentions_uses_is_no_key(self):
        text = WORKFLOW.split('      - uses:')[0] + '      # uses: actions/checkout@v4\n      - name: uses the cache\n        run: true\n'
        self.assertEqual([p for p in build.check_docs({**make(), '.github/workflows/w.yml': text}).problems], [])

    def test_a_file_that_is_no_workflow_is_not_looked_at(self):
        for path in ('.github/workflows/sub/w.yml', '.github/actions/a/notes.yml', 'samples/a/.github/workflows/w.yml',
                     '.github/workflows/notes.md', '.github/actions/action.yml', 'samples/a/.github/actions/a/action.yml'):
            with self.subTest(path=path):
                self.assertEqual(self.workflow('actions/checkout@v4', path), set())

    def test_an_action_of_this_repository_is_looked_at_as_a_workflow_is(self):
        # #178: a workflow that uses ./path runs the actions that action names
        for path in ('.github/actions/a/action.yml', '.github/actions/a/action.yaml', '.github/actions/group/a/action.yml'):
            with self.subTest(path=path):
                self.assertEqual(self.workflow('actions/checkout@v4', path), {('action-unpinned', path)})
                self.assertEqual(self.workflow(f'actions/checkout@{COMMIT}', path), set())


class Markers(unittest.TestCase):
    def test_missing_marker(self):
        snap = make()
        snap[build.SPEC] = snap[build.SPEC].replace('<!-- END:APPENDIX_A -->', '')
        self.assertEqual(rules(snap), {('marker', build.SPEC)})


def revision(version, rows=()):
    """A whole document set at a version that passes every check, with these rows in review-log chapter 4:
    check_revision reads its spec header and its log, and --check-staged checks all of it."""
    snap = {path: text.replace('v9.9.9', version) for path, text in make().items()}
    log = snap[build.REVIEW] + '\n## 4. 修訂紀錄\n\n| 版本 | 日期 | 內容 |\n|---|---|---|\n'
    log += ''.join(f'| {v} | 2026-01-01 | 修訂。 |\n' for v in rows)
    log += '\n## 5. 已取消的宣稱\n\n| v0.0.0 | 不是修訂紀錄 |\n'
    return regenerated({**snap, build.REVIEW: log})


BASE = revision('v1.4.5', rows=['v1.4.5'])
BUMPED = revision('v1.4.6', rows=['v1.4.5', 'v1.4.6'])
GOVERNED = ['docs/toolkit/spec.md', 'docs/toolkit/tools/build.py', 'docs/toolkit/README.md', 'GLOSSARY.md',
            'docs/adr/0001-x.md', 'CODING_STANDARDS.md', 'AGENTS.md', 'docs/agents/issue-tracker.md',
            '.claude/agents/reviewer.md', '.github/workflows/docs-check.yml', '.githooks/pre-commit']
EXEMPT = ['toolkit/scan.py', 'samples/a/b.json', 'README.md', 'CLAUDE.md', 'rust/maz-secrets/src/main.rs',
          '.github/ISSUE_TEMPLATE/bug.md']


class RevisionMustBumpVersion(unittest.TestCase):
    """check_revision(changed, base, new, parents): one revision, the paths it changed, two snapshots."""

    def test_each_governed_path_without_a_bump_is_a_problem(self):
        for path in GOVERNED:
            with self.subTest(path=path):
                problems = build.check_revision([path], BASE, BASE)
                self.assertEqual([p.rule for p in problems], ['revision-version'])
                self.assertIn(path, problems[0].message)
                self.assertIn('v1.4.5', problems[0].message)

    def test_every_changed_governed_path_is_named(self):
        problems = build.check_revision(['GLOSSARY.md', 'toolkit/scan.py', 'AGENTS.md'], BASE, BASE)
        self.assertEqual(len(problems), 1)
        self.assertIn('GLOSSARY.md', problems[0].message)
        self.assertIn('AGENTS.md', problems[0].message)
        self.assertNotIn('toolkit/scan.py', problems[0].message)

    def test_newer_version_with_its_row_passes(self):
        for path in GOVERNED:
            with self.subTest(path=path):
                self.assertEqual(build.check_revision([path], BASE, BUMPED), [])

    def test_newer_version_without_its_row_is_a_problem(self):
        new = revision('v1.4.6', rows=['v1.4.5'])
        problems = build.check_revision(['GLOSSARY.md'], BASE, new)
        self.assertEqual([p.rule for p in problems], ['revision-log'])
        self.assertIn('v1.4.6', problems[0].message)

    def test_row_in_another_chapter_does_not_count(self):
        new = revision('v1.4.6', rows=['v1.4.5'])
        new[build.REVIEW] = new[build.REVIEW].replace('v9.9.9', 'v1.4.6')
        self.assertEqual([p.rule for p in build.check_revision(['GLOSSARY.md'], BASE, new)], ['revision-log'])

    def test_older_version_is_a_problem(self):
        new = revision('v1.4.4', rows=['v1.4.5', 'v1.4.4'])
        problems = build.check_revision(['GLOSSARY.md'], BASE, new)
        self.assertEqual([p.rule for p in problems], ['revision-version'])
        self.assertIn('v1.4.4', problems[0].message)

    def test_versions_compare_as_numbers(self):
        base, new = revision('v1.4.9', rows=['v1.4.9']), revision('v1.4.10', rows=['v1.4.9', 'v1.4.10'])
        self.assertEqual(build.check_revision(['GLOSSARY.md'], base, new), [])

    def test_paths_outside_the_rule_need_no_bump(self):
        self.assertEqual(build.check_revision(EXEMPT, BASE, BASE), [])

    def test_lookalike_paths_are_not_governed(self):
        self.assertEqual(build.check_revision(['docs/toolkit-extra/a.md', 'GLOSSARY.md.bak', 'docs/other.md'],
                                              BASE, BASE), [])

    def test_root_commit_and_merge_commit_are_not_checked(self):
        self.assertEqual(build.check_revision(['GLOSSARY.md'], None, BASE, parents=0), [])
        self.assertEqual(build.check_revision(['GLOSSARY.md'], BASE, BASE, parents=2), [])

    def test_unreadable_version_is_a_problem(self):
        new = {**BASE, build.SPEC: '# 規格\n'}
        self.assertEqual([p.rule for p in build.check_revision(['GLOSSARY.md'], BASE, new)], ['header-missing'])

    def test_a_change_to_a_workflow_or_a_hook_needs_a_bump(self):
        # The checks themselves: a change to them leaves a record (CODING_STANDARDS rule 19)
        for path in ('.github/workflows/env-tests.yml', '.githooks/pre-commit', '.github/dependabot.yml', '.github/supply-exceptions.toml'):
            with self.subTest(path=path):
                self.assertEqual([p.rule for p in build.check_revision([path], BASE, BASE)], ['revision-version'])
                self.assertEqual(build.check_revision([path], BASE, BUMPED), [])
        for path in ('.github/ISSUE_TEMPLATE/bug.md', 'rust/maz-secrets/src/main.rs'):
            with self.subTest(path=path):
                self.assertEqual(build.check_revision([path], BASE, BASE), [])

    def test_a_change_to_a_tool_ci_runs_as_a_check_needs_a_bump(self):
        # a check tool that always passes weakens CI as much as a step removed (CODING_STANDARDS rule 19)
        for path in ('toolkit/tools/check_docker_engine.py', 'toolkit/tools/check_rust_toolchain.py',
                     'toolkit/tools/fetch-supabase-cli.sh', 'toolkit/tools/pull_build_images.py',
                     'toolkit/tools/install.sh', 'toolkit/tools/rtm.py', 'toolkit/tools/supply-chain.sh',
                     'toolkit/tools/supply_chain.py', 'toolkit/tools/synthetic-fixtures.sha256',
                     'toolkit/tools/env_tests.py', 'toolkit/tools/group_evidence.py', 'toolkit/tests/group-cases.txt',
                     'toolkit/tools/independent_review.py',
                     'toolkit/tests/acceptance_set.py',
                   'toolkit/tools/candidate.py', 'toolkit/tools/rebuild_services.py', 'toolkit/tests/release_groups.py', 'toolkit/tools/supply_chain_evidence.py'):
            with self.subTest(path=path):
                self.assertEqual([p.rule for p in build.check_revision([path], BASE, BASE)], ['revision-version'])
                self.assertEqual(build.check_revision([path], BASE, BUMPED), [])
        for path in ('toolkit/tests/test_scan.py', 'toolkit/scan.py'):
            with self.subTest(path=path):
                self.assertEqual(build.check_revision([path], BASE, BASE), [])

    def test_readme_version_rule_lists_exactly_the_governed_paths(self):
        text = Path(build.REPO, build.README).read_text(encoding='utf-8')
        sentence = next(line for line in text.splitlines() if line.startswith('- 改動 `docs/toolkit/`'))
        listed = set(re.findall(r'`([^`]+)`', sentence.split('時，')[0])) - {'tools/'}
        self.assertEqual(listed, set(build.VERSIONED_PATHS))


    def test_a_bump_alone_passes(self):
        """Only the version headers and the log row change: the revision that bumps is itself accepted."""
        bumped_files = [build.SPEC, build.DESIGN, build.REVIEW, build.SCOPE]
        self.assertEqual(build.check_revision(bumped_files, BASE, BUMPED), [])
        self.assertEqual([p.rule for p in build.check_revision(bumped_files, BASE, BASE)], ['revision-version'])


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class RevisionGitLayer(unittest.TestCase):
    """The --check-staged and --check-commits modes over throwaway repositories, through main()."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.repo = Path(self.dir.name)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.email', 'a@b')
        self.git('config', 'user.name', 't')

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def write(self, snap, **extra):
        for path, text in {**snap, **extra}.items():
            f = self.repo / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text, encoding='utf-8', newline='')

    def commit(self, message, snap=None, **extra):
        self.write(snap or {}, **extra)
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)
        return self.git('rev-parse', 'HEAD')

    def run_main(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = build.main(list(argv), repo=self.repo)
        return code, err.getvalue()

    def test_staged_in_a_repository_without_commits_is_not_checked(self):
        self.write(BASE, **{'GLOSSARY.md': 'a'})
        self.git('add', '-A')
        self.assertEqual(self.run_main('--check-staged'), (0, ''))

    def test_staged_while_a_merge_is_in_progress_is_not_checked(self):
        self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        self.git('checkout', '-q', '-b', 'side')
        self.commit('side', **{'other.txt': 'x'})
        self.git('checkout', '-q', 'main')
        self.commit('main', **{'more.txt': 'y'})
        subprocess.run(['git', '-C', str(self.repo), 'merge', '--no-commit', '--no-ff', 'side'], check=True, capture_output=True)
        self.write({}, **{'GLOSSARY.md': 'merged change'})
        self.git('add', '-A')
        self.assertEqual(self.run_main('--check-staged'), (0, ''))

    def test_check_staged_works_on_the_repository_given_with_repo(self):
        self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        self.write({}, **{'GLOSSARY.md': 'b'})
        self.git('add', '-A')
        code, out, err = run_cli('--check-staged', '--repo', str(self.repo))
        self.assertEqual(code, 2)
        self.assertIn('[revision-version]', err)

    def test_staged_change_without_a_bump_still_fails(self):
        self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        self.write({}, **{'GLOSSARY.md': 'b'})
        self.git('add', '-A')
        code, err = self.run_main('--check-staged')
        self.assertEqual(code, 2)
        self.assertIn('[revision-version]', err)

    def test_an_output_regenerated_but_left_unstaged_fails_the_staged_check(self):
        """The working directory is right; the commit would not be: v0.1-scope.md was not staged."""
        self.commit('base', BASE)
        self.write(BUMPED)
        self.assertEqual(build.check_docs(build.load_snapshot(self.repo)).updates, {})  # --check would pass
        self.git('add', build.SPEC, build.DESIGN, build.REVIEW)
        code, err = self.run_main('--check-staged')
        self.assertEqual(code, 2)
        self.assertIn('[staged-stale]', err)
        self.assertIn('v0.1-scope.md', err)
        self.git('add', build.SCOPE)
        self.assertEqual(self.run_main('--check-staged'), (0, ''))

    def test_a_document_error_that_is_staged_fails_the_staged_check_even_when_the_working_copy_is_fixed(self):
        self.commit('base', BASE)
        broken = {**BUMPED, build.DESIGN: BUMPED[build.DESIGN] + '\n見 `TK-ZZZ-999`。\n'}
        self.write(broken)
        self.git('add', '-A')
        self.write(BUMPED)  # fixed in the working directory, but that is not what is staged
        code, err = self.run_main('--check-staged')
        self.assertEqual(code, 2)
        self.assertIn('staged: ', err)
        self.assertIn('TK-ZZZ-999', err)
        self.git('add', '-A')
        self.assertEqual(self.run_main('--check-staged'), (0, ''))

    def test_a_staged_change_outside_the_documents_passes(self):
        self.commit('base', BASE)
        self.write({}, **{'toolkit/scan.py': 'x = 1\n'})
        self.git('add', '-A')
        self.assertEqual(self.run_main('--check-staged'), (0, ''))

    def test_base_that_is_not_an_ancestor_of_head_falls_back_to_the_merge_base(self):
        """A force push: the old tip is a real commit, but no longer in HEAD's history."""
        root = self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        old_tip = self.commit('old work', **{'GLOSSARY.md': 'old'})
        self.git('reset', '-q', '--hard', root)
        self.commit('forgot to bump', **{'GLOSSARY.md': 'new'})
        code, err = self.run_main('--check-commits', old_tip, '--fallback', root)
        self.assertEqual(code, 2)
        self.assertIn('[revision-version]', err)

    def test_unusable_base_on_the_fallback_branch_itself_still_checks_the_head_commit(self):
        """A first push or an unfetchable force-push tip, made on the default branch: base..HEAD would be empty."""
        self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        head = self.commit('forgot to bump', **{'GLOSSARY.md': 'b'})
        for base in ('0' * 40, 'f' * 40, ''):
            with self.subTest(base=base):
                code, err = self.run_main('--check-commits', base, '--fallback', 'main')
                self.assertEqual(code, 2)
                self.assertIn(head[:10], err)
                self.assertIn('[revision-version]', err)

    def test_unusable_base_on_the_fallback_branch_passes_when_the_head_commit_is_fine(self):
        self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        self.commit('bump', BUMPED, **{'GLOSSARY.md': 'b'})
        self.assertEqual(self.run_main('--check-commits', '0' * 40, '--fallback', 'main'), (0, ''))

    def test_unusable_base_with_a_root_or_merge_head_checks_nothing(self):
        self.write(BASE, **{'GLOSSARY.md': 'a'})
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'root, no bump needed')
        self.assertEqual(self.run_main('--check-commits', '0' * 40, '--fallback', 'main'), (0, ''))
        self.git('checkout', '-q', '-b', 'side')
        self.commit('side', **{'GLOSSARY.md': 'side'})
        self.git('checkout', '-q', 'main')
        self.commit('main', **{'GLOSSARY.md': 'main'})
        self.git('merge', '-q', '--no-ff', '-X', 'ours', '-m', 'merge', 'side')
        self.assertEqual(self.run_main('--check-commits', '0' * 40, '--fallback', 'main'), (0, ''))

    def test_commits_each_missing_a_bump_are_all_named(self):
        root = self.commit('base', BASE, **{'GLOSSARY.md': 'a'})
        first = self.commit('one', **{'GLOSSARY.md': 'b'})
        second = self.commit('two', **{'GLOSSARY.md': 'c'})
        code, err = self.run_main('--check-commits', root)
        self.assertEqual(code, 2)
        self.assertIn(first[:10], err)
        self.assertIn(second[:10], err)


class DiskAdapter(unittest.TestCase):
    def test_snapshot_keeps_cr(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'a.md').write_bytes('甲\r\n'.encode('utf-8'))
            Path(d, 'b.pdf').write_bytes(b'\xff\xfe\x00')
            Path(d, '.git').mkdir()
            Path(d, '.git', 'c.md').write_text('x', encoding='utf-8')
            self.assertEqual(build.load_snapshot(Path(d)), {'a.md': '甲\r\n'})

    def test_outside_a_clone_tool_state_is_not_read(self):
        with tempfile.TemporaryDirectory() as d:
            for path in ('a.md', '.venv/lib/site.md', 'scratch/logs/run.md', '.agents/skills/x.md',
                         'docs/__pycache__/y.md', 'docs/kept.md'):
                Path(d, path).parent.mkdir(parents=True, exist_ok=True)
                Path(d, path).write_text('x', encoding='utf-8')
            self.assertEqual(sorted(build.load_snapshot(Path(d))), ['a.md', 'docs/kept.md'])

    def test_in_a_clone_only_what_git_tracks_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            git = lambda *args: subprocess.run(['git', '-C', d, *args], check=True, capture_output=True)
            git('init', '-q')
            for path, text in (('tracked.md', 'old'), ('added.md', 'new file'), ('draft.md', 'not added'),
                               ('.gitignore', 'scratch/\n'), ('scratch/log.md', 'ignored')):
                Path(d, path).parent.mkdir(parents=True, exist_ok=True)
                Path(d, path).write_text(text, encoding='utf-8')
            git('add', 'tracked.md', 'added.md', '.gitignore')
            Path(d, 'tracked.md').write_text('edited, not staged', encoding='utf-8')
            self.assertEqual(build.load_snapshot(Path(d)), {'tracked.md': 'edited, not staged', 'added.md': 'new file',
                                                            '.gitignore': 'scratch/\n'})  # the working copy of them
            self.assertEqual(build.load_staged_snapshot(Path(d))['tracked.md'], 'old')  # the index

    def test_real_repo_is_clean(self):
        result = build.check_docs(build.load_snapshot())
        self.assertEqual([build.format_problem(p) for p in result.problems], [])
        self.assertEqual(list(result.updates), [], 'generated outputs are stale; run tools/build.py')


if __name__ == '__main__':
    unittest.main()
