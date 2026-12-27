"""The acceptance set of the repository's own samples, as the sample maintainer runs and reviews it.

    python3 -I toolkit/tests/acceptance_set.py sheet [--out FILE]
    python3 -I toolkit/tests/acceptance_set.py run [--mode regression|release] --out DIRECTORY

`sheet` writes a review sheet of samples/object-authz/ground-truth.json for its second reviewer (TK-VAL-013):
each case with what its test does, what is expected and why, next to the policies of the sample version it was
read from. It runs nothing and needs no Docker.

`run` makes every scan run the ground truth names, each through the command line into a sealed directory, then
evaluates them (〈定義：v0.1 驗收〉) into DIRECTORY/acceptance. It needs Docker and the Supabase CLI
(MAZ_SUPABASE_BIN), and takes as long as eight stacks take to build and test. Exit status: that of the
acceptance (0 passed, 1 selected mode did not pass, 2 refused), or 3 when a scan wrote no report.

This lives with the tests, not with the toolkit's tools, because it acts as the owner of the samples: it accepts
the confirmation items and issues the test authorization of each run, which the toolkit itself never does
(TK-REQ-009, 〈定義：測試授權紀錄〉). Those records are the ones the tests use (toolkit/tests/test_scan.py).
"""
import argparse
import io
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:  # run as a script under -I, which leaves the working directory off the path
    sys.path.insert(0, str(REPO))

GROUND_TRUTH = REPO / 'samples' / 'object-authz' / 'ground-truth.json'
SHARED_RUNS = ('vulnerable', 'patched', 'legit', 'lax-update-policy',  # the full plan with the template's own cases
               'owner-only-policies')
# The undeterminable run (TK-VAL-001): one read by another tenant's user, under each fault and without one
TINY = {'timeout_seconds': 0.000001}
FAULTS = {'READ-normal': {}, 'READ-observer-down': {'fault': 'observer-unavailable'},
          'READ-timeout': {'limits': TINY}, 'READ-observer-timeout': {'fault': 'observer-timeout'},
          'READ-api-unreachable': {'fault': 'api-unreachable'},
          'READ-injection-timeout': {'fault': 'session-revoked', 'limits': TINY},
          'READ-session-revoked': {'fault': 'session-revoked'}, 'READ-after-the-faults': {}}


def load(path=GROUND_TRUTH):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def manifest_of(run):
    """(the ScanManifest of one run of the ground truth, whether it is a self-validation run). The plan holds
    every case the ground truth names for the run: ValueError when it lacks one. A run of the full plan also
    holds cases the ground truth does not judge (unjudged() names them)."""
    from toolkit.tests import test_scan
    name, version, wanted = run['run'], run['sample_version'], [c['test_id'] for c in run['cases']]
    self_validation = False
    if name in SHARED_RUNS:
        m = test_scan.shared_manifest(version)
    elif run.get('kind') == 'undeterminable':
        m = test_scan.manifest(version)
        read = next(t for t in m['tests'] if t['test_id'] == 'READ-other-tenant')
        if list(FAULTS) != wanted:  # the faults follow one another in one stack: their order is part of the run
            raise ValueError(f'run {name}: the ground truth names {wanted}, the faults are run as {list(FAULTS)}')
        m['tests'] = [dict(read, test_id=test_id, **change) for test_id, change in FAULTS.items()]
        self_validation = True
    else:  # a sample with one failing check: only the cases the ground truth names
        m = test_scan.manifest(version)
        m['tests'] = [t for t in m['tests'] if t['test_id'] in wanted]
    lacking = sorted(set(wanted) - {t['test_id'] for t in m['tests']})
    if lacking:
        raise ValueError(f'run {name}: the plan lacks the cases {lacking} that the ground truth names')
    return m, self_validation


def unjudged(run, manifest):
    """The cases the plan of a run holds and its ground truth does not name: they are run and reported, and no
    acceptance group compares their results with anything."""
    wanted = {c['test_id'] for c in run['cases']}
    return sorted(t['test_id'] for t in manifest['tests'] if t['test_id'] not in wanted)


# --- the review sheet -----------------------------------------------------------------------------------------

def _cell(text):
    return str(text).replace('|', '\\|').replace('\n', ' ')


def _what(test):
    """What a test does, in one line: who asks, for what, through which template."""
    parts = [f'`{test.get("actor_ref", "?")}`', f'template `{test.get("template_id", "?")}`']
    for key in ('method', 'resource_ref', 'api_key', 'fault'):
        if test.get(key):
            parts.append(f'{key} `{test[key]}`')
    if test.get('limits'):
        parts.append(f'limits `{json.dumps(test["limits"])}`')
    return ', '.join(parts)


def _policies(version):
    """The policy and row-level-security statements of a sample version, as the migrations have them:
    [(file, first line, statement text)]."""
    from toolkit import extract
    root = REPO / 'samples' / 'object-authz' / version
    texts = extract.read_migrations(root)
    found = []
    for fact in extract.extract_facts(texts)['facts']:
        if fact.get('kind') not in ('policy', 'rls'):
            continue
        file, start = fact['source']['file'], fact['source']['line']
        lines = (texts.get(file) or '').splitlines()
        end = next((i for i in range(start, len(lines) + 1) if lines[i - 1].rstrip().endswith(';')), start)
        found.append((file, start, '\n'.join(lines[start - 1:end])))
    return sorted(set(found))


def sheet(truth):
    """The review sheet as Markdown."""
    source = truth['source']
    out = ['# 基準答案覆核表：samples/object-authz', '',
           '這份表由 `toolkit/tests/acceptance_set.py sheet` 依 `samples/object-authz/ground-truth.json` 與各樣本版本的'
           '遷移檔產生，不含任何模型輸出，也沒有執行任何測試。', '',
           '## 覆核者要做的事', '',
           '1. 逐列核對：依「測試做什麼」與該版本的政策，自己判斷預期結果，再與「預期」「依據」兩欄比對。',
           '2. 有不同意的列，請標記者修正 `ground-truth.json` 後重新產生本表。',
           '3. 全部同意後，在 `ground-truth.json` 的 `source` 填入 `reviewed_by` 與 `reviewed_at`'
           '（兩者一起填；覆核者不得與標記者相同，也不得是模型）。', '',
           f'- **標記者**：{source.get("labelled_by")}（{source.get("labelled_at")}）',
           f'- **覆核者**：{source.get("reviewed_by") or "尚未覆核"}'
           + (f'（{source["reviewed_at"]}）' if source.get('reviewed_at') else ''),
           f'- **案例數**：{sum(len(r["cases"]) for r in truth["runs"])} 個執行案例，'
           f'{len(truth["protection"])} 個平台自身防護案例', '',
           '預期結果的意思：`passed` 是受測應用守住了這項需求；`failed` 是沒守住，應成為一項問題；'
           '`undetermined` 是這個案例無法判定，不得當成通過或失敗。', '']
    shown = set()
    for run in truth['runs']:
        version = run['sample_version']
        manifest, self_validation = manifest_of(run)
        tests = {t['test_id']: t for t in manifest['tests']}
        out += [f'## 執行 `{run["run"]}`（樣本版本 `{version}`）', '']
        if self_validation:
            out += ['這是工具包自我驗收的執行：同一個讀取案例在各種注入的故障下各跑一次。', '']
        if version in shown:
            out += [f'政策與上方樣本版本 `{version}` 相同。', '']
        else:
            shown.add(version)
            out += [f'### `{version}` 的政策', '']
            for file, line, text in _policies(version):
                out += [f'`{file}` 第 {line} 行：', '', '```sql', text, '```', '']
        out += ['| 案例 | 需求 | 測試做什麼 | 預期 | 依據 | 同意 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
        for case in run['cases']:
            test = tests[case['test_id']]
            out.append(f'| `{case["test_id"]}` | `{test.get("requirement_id", "")}` | {_cell(_what(test))} | '
                       f'`{case["expected"]}` | {_cell(case["basis"])} | ☐ |')
        out.append('')
        extra = unjudged(run, manifest)
        if extra:
            out += [f'這次執行的計畫另有 {len(extra)} 個案例不在基準答案中，會執行並寫進報告，但驗收不比對它們的結果：'
                    + '、'.join(f'`{e}`' for e in extra) + '。', '']
    out += ['## 平台自身防護案例', '',
            '這些案例不對受測樣本，而是對工具包自己：預期都是 `holds`（防護成立）。請對照所列條文在 '
            '`docs/toolkit/spec.md` 的內容，確認「依據」說的是那條條文要求的事。', '',
            '| 案例 | 群組 | 條文 | 預期 | 依據 | 同意 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
    for case in truth['protection']:
        out.append(f'| `{case["case_id"]}` | {case["group"]} | `{case["requirement"]}` | `{case["expected"]}` | '
                   f'{_cell(case["basis"])} | ☐ |')
    return '\n'.join(out) + '\n'


# --- running the set --------------------------------------------------------------------------------------------

def run_set(truth, out_dir, out, err, prepare=None, mode='regression', env_logs=()):
    """Scan every run of the ground truth into out_dir/<run>, then evaluate them into out_dir/acceptance.
    The control-zone records of the runs are kept in out_dir/control. Returns the exit status."""
    from toolkit import acceptance, scan_cli
    from toolkit.tests import test_scan
    directory = Path(out_dir)
    control_dir = directory / 'control'
    control_dir.mkdir(parents=True, exist_ok=True)
    from unittest.mock import patch
    with patch.object(test_scan, 'CONTROL', control_dir):
        reports = []
        for run in truth['runs']:
            name = run['run']
            manifest, self_validation = manifest_of(run)
            path = control_dir / f'manifest-{name}.json'
            path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            argv = ['--manifest', str(path), '--out', str(directory / name)] + (['--self-validation'] if self_validation else [])
            print(f'scan {name}: starting', file=out, flush=True)
            said = io.StringIO()
            code = scan_cli.main(argv, said, err, **({'prepare': prepare} if prepare else {}))
            print(f'scan {name}: exit status {code}; {said.getvalue().strip().splitlines()[-1] if said.getvalue().strip() else "no output"}',
                  file=out, flush=True)
            if code != scan_cli.EXIT_REPORT:  # refused or failed: whatever is in its directory is not this run's report
                print(f'scan {name} wrote no report; the set was not evaluated', file=err)
                return 3
            reports.append((name, directory / name, path))
    truth_path = control_dir / 'ground-truth.json'
    truth_path.write_text(json.dumps(truth, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    argv = ['--mode', mode, '--ground-truth', str(truth_path), '--out', str(directory / 'acceptance')]
    for log in env_logs:
        argv += ['--env-log', log]
    for name, where, manifest in reports:  # the manifest's salt keys the seal of the report (#218)
        argv += ['--report', f'{name}={where}', '--manifest', f'{name}={manifest}']
    supplemental = None
    if mode == 'release':
        from toolkit.tests import release_groups
        supplemental = release_groups.collect()
    return acceptance.main(argv, out, err, supplemental=supplemental)


def main(argv=None, out=sys.stdout, err=sys.stderr, prepare=None):
    parser = argparse.ArgumentParser(prog='acceptance_set.py', description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    for name, text in (('sheet', 'write the review sheet of the ground truth'),
                       ('run', 'scan every run of the ground truth and evaluate them')):
        sub = commands.add_parser(name, help=text)
        if name == 'run':
            sub.add_argument('--env-log', action='append', default=[], help='supplemental release evidence')
            sub.add_argument('--mode', choices=('regression', 'release'), default='regression')
        sub.add_argument('--ground-truth', default=str(GROUND_TRUTH), help='the ground truth, a JSON file')
        sub.add_argument('--out', required=name == 'run',
                         help='the file to write the sheet to (standard output without it)' if name == 'sheet'
                         else 'a new directory for the reports, their control-zone records and the acceptance')
    args = parser.parse_args(argv)
    try:
        truth = load(args.ground_truth)
        if args.command == 'sheet':
            text = sheet(truth)
            if args.out:
                with open(args.out, 'x', encoding='utf-8', newline='\n') as f:  # never over an annotated sheet
                    f.write(text)
                print(f'review sheet: {args.out}', file=err)
            else:
                out.write(text)
            return 0
        if Path(args.out).exists() and any(Path(args.out).iterdir()):
            raise ValueError(f'{args.out} is not empty; a run of the set starts in a new directory')
        if args.env_log and args.mode != 'release':
            raise ValueError('--env-log requires release mode')
        return run_set(truth, args.out, out, err, prepare, args.mode, args.env_log)
    except (OSError, ValueError, KeyError) as e:
        print(f'refused: {type(e).__name__}: {e}', file=err)
        return 2


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    sys.exit(main())
