"""Generate a Requirements Traceability Matrix (RTM) for the 141 v0.1 must-do requirements.

    python3 -I toolkit/tools/rtm.py [--out docs/toolkit/v0.1-rtm.md] [--json FILE]

Reads docs/toolkit/spec.md and docs/toolkit/tools/groups.json, scans toolkit/ and rust/ for implementation
references and toolkit/tests/ for test references, and reports which v0.1a/v0.1b requirements have code
traceability, test traceability, or still lack explicit references.
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TK_RE = re.compile(r'\bTK-[A-Z]{3}-\d{3}\b')
REQ_HEAD_RE = re.compile(r'^####\s+(TK-[A-Z]{3}-\d{3})\s+(.+)$')
V01_RE = re.compile(r'^-\s+\*\*v0\.1\*\*：\s*(.+)$')


def parse_v01_requirements(repo=REPO):
    """Return ordered list of v0.1 must-do requirements from docs/toolkit/spec.md."""
    spec = (Path(repo) / 'docs' / 'toolkit' / 'spec.md').read_text(encoding='utf-8').splitlines()
    groups = json.loads((Path(repo) / 'docs' / 'toolkit' / 'tools' / 'groups.json').read_text(encoding='utf-8'))
    domain_group = groups.get('area_default', {})
    override = {}
    for group, members in groups.get('overrides', {}).items():
        for req_id in members:
            if req_id in override:
                raise ValueError(f'duplicate group assignment for {req_id}')
            override[req_id] = group
    reqs, current = [], None
    for line in spec:
        m = REQ_HEAD_RE.match(line)
        if m:
            if current and current.get('v01', '').startswith('必做'):
                reqs.append(current)
            req_id, title = m.group(1), m.group(2).strip()
            domain = req_id.split('-')[1]
            current = {'id': req_id, 'title': title, 'domain': domain,
                       'group': override.get(req_id, domain_group.get(domain, '—')), 'v01': ''}
            continue
        if current is not None:
            vm = V01_RE.match(line)
            if vm:
                current['v01'] = vm.group(1).strip()
    if current and current.get('v01', '').startswith('必做'):
        reqs.append(current)
    return reqs


def _scan_refs(paths, repo):
    found = {}
    for path in sorted(paths):
        if not path.is_file():
            continue
        rel = path.relative_to(repo).as_posix()
        text = path.read_text(encoding='utf-8', errors='replace')
        for req_id in set(TK_RE.findall(text)):
            found.setdefault(req_id, []).append(rel)
    return {k: sorted(v) for k, v in found.items()}


def collect(repo=REPO):
    """Collect traceability rows for all v0.1 must-do requirements."""
    repo = Path(repo)
    impl_files = (
        list((repo / 'toolkit').glob('*.py'))
        + list((repo / 'toolkit' / 'tools').glob('*.py'))
        + list((repo / 'toolkit' / 'tools').glob('*.sh'))
        + list((repo / 'toolkit' / 'schemas').glob('*.json'))
        + list((repo / 'toolkit' / 'policy-templates').glob('*.json'))
        + list((repo / 'rust' / 'maz-secrets' / 'src').glob('*.rs'))
    )
    test_files = list((repo / 'toolkit' / 'tests').glob('*.py'))
    impl_refs = _scan_refs(impl_files, repo)
    test_refs = _scan_refs(test_files, repo)
    rows = []
    for req in parse_v01_requirements(repo):
        impl = impl_refs.get(req['id'], [])
        tests = test_refs.get(req['id'], [])
        if impl and tests:
            status = 'traced_both'
        elif impl:
            status = 'impl_only'
        elif tests:
            status = 'test_only'
        else:
            status = 'untraced'
        rows.append({**req, 'impl': impl, 'tests': tests, 'status': status})
    return rows


STATUS_LABELS = {
    'traced_both': '已追溯（程式＋測試）',
    'impl_only': '僅程式追溯',
    'test_only': '僅測試追溯',
    'untraced': '待補程式碼追溯',
}


def render_markdown(rows):
    """Render the RTM rows as Markdown."""
    v01a = sum(1 for r in rows if 'v0.1a' in r['v01'])
    v01b = sum(1 for r in rows if 'v0.1b' in r['v01'])
    counts = {k: sum(1 for r in rows if r['status'] == k) for k in STATUS_LABELS}
    lines = [
        '# v0.1 必做需求追蹤矩陣（RTM）',
        '',
        '<!-- 本檔由 toolkit/tools/rtm.py 依 docs/toolkit/spec.md、toolkit/ 與 rust/ 自動產生。 -->',
        '',
        '本表彙整《v0.1 最小範圍》全部必做條文在程式碼（`toolkit/`、`rust/`）與測試（`toolkit/tests/`）中的 `TK-` 追溯狀態。',
        '注意：程式碼出現 `TK-` 引用表示已建立追溯，不等於已完成真實 E1 環境或真實供應商端點的人工獨立驗收。',
        '',
        '## 摘要',
        '',
        f'- **v0.1 必做條文總數**：{len(rows)} 條（v0.1a {v01a} 條、v0.1b {v01b} 條）',
        f'- **已追溯（程式＋測試）**：{counts["traced_both"]} 條',
        f'- **僅程式追溯**：{counts["impl_only"]} 條',
        f'- **僅測試追溯**：{counts["test_only"]} 條',
        f'- **待補程式碼追溯**：{counts["untraced"]} 條',
        '',
        '## 逐條追蹤表',
        '',
        '| 條文 | 階段 | 群組 | 狀態 | 實作位置 | 測試位置 |',
        '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ]
    for r in rows:
        stage = 'v0.1a' if 'v0.1a' in r['v01'] else 'v0.1b'
        impl = '、'.join(f'`{p}`' for p in r['impl']) or '—'
        tests = '、'.join(f'`{p}`' for p in r['tests']) or '—'
        lines.append(f'| `{r["id"]}` | {stage} | {r["group"]} | {STATUS_LABELS[r["status"]]} | {impl} | {tests} |')
    return '\n'.join(lines) + '\n'


def current(rows, path=REPO / 'docs/toolkit/v0.1-rtm.md'):
    try:
        return path.read_bytes() == render_markdown(rows).encode('utf-8')
    except OSError:
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate v0.1 Requirements Traceability Matrix.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='fail if the checked-in matrix is stale')
    mode.add_argument('--out', help='write Markdown RTM to this file')
    parser.add_argument('--json', dest='json_out', help='write JSON RTM to this file')
    args = parser.parse_args(argv)
    rows = collect(REPO)
    if args.check:
        if not current(rows, REPO / 'docs/toolkit/v0.1-rtm.md'):
            print('Regenerate with python3 -I toolkit/tools/rtm.py --out docs/toolkit/v0.1-rtm.md', file=sys.stderr)
            return 1
        return 0
    md = render_markdown(rows)
    if args.out:
        Path(args.out).write_text(md, encoding='utf-8', newline='\n')
    else:
        sys.stdout.write(md)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(rows, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
