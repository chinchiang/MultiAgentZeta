"""〈定義：JSON 檔的巢狀上限〉 as a table: each file its three lists name, read through its public reader, against each
way a file can fail to be there or to be read.

A row is a file: where its reader is, what spec.md says happens when the file does not exist, and what happens when
it cannot be read. A column is a bad file. Missing is the one column that says "does not exist"; the six others are
the ways the definition makes a file unreadable (it is there but cannot be opened, or its presence cannot be told, or
its path is one no file can have, or it is not UTF-8, not JSON, or nested past 900 levels). Each cell is the outcome
the row's definition gives that column.
"""
import hashlib
import os
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = os.geteuid() == 0  # root opens what permissions refuse: the two permission columns cannot be produced


@dataclass(frozen=True)
class Bad:
    """A way the file fails: make(directory, name) puts the file of that name in place, under directory or a
    directory made under it, and gives (path, the bytes there or None)."""
    name: str
    make: Callable
    needs_permissions: bool = False


def _write(data):
    def make(d, name, setup):
        setup(d, data)
        path = d / name
        path.write_bytes(data)
        return path, data
    return make


def _missing(d, name, setup):
    setup(d, None)
    return d / name, None


def _unsearchable(d, name, setup):
    sub = d / 'sub'
    sub.mkdir()
    setup(sub, b'{}')
    (sub / name).write_bytes(b'{}')
    sub.chmod(0o600)  # readable, not searchable: whether the file is there cannot be told
    return sub / name, b'{}'


def _no_permission(d, name, setup):
    path, data = _write(b'{}')(d, name, setup)
    path.chmod(0)
    return path, data


def _nul_path(d, name, setup):
    return Path(str(d) + '\x00') / name, None  # a directory no path can name, so nothing can be set up in it


MISSING = Bad('does not exist', _missing)
UNREADABLE = (
    Bad('directory cannot be searched', _unsearchable, needs_permissions=True),
    Bad('no read permission', _no_permission, needs_permissions=True),
    Bad('not UTF-8', _write(b'\xff\xfe{}')),
    Bad('not JSON', _write(b'not json')),
    Bad('nested 901 levels', _write(b'[' * 901 + b']' * 901)),
    Bad('a path with a NUL', _nul_path),
)


def digest_of(data):
    """The digest a ScanManifest would reference: of the bytes there, or any digest when there are none."""
    return 'sha256:' + hashlib.sha256(data if data is not None else b'').hexdigest()


@dataclass(frozen=True)
class Row:
    """A file of the definition's lists. read(directory, path, data) runs its public reader on the file at path, in a
    working directory of its own, and names the outcome; the two expected outcomes are what spec.md says."""
    name: str
    spec: str  # where spec.md says it
    read: Callable
    when_missing: str
    when_unreadable: str
    filename: str = 'file.json'  # a reader that looks for a fixed name in a directory gets that name
    setup: Callable = lambda directory, data: None  # what the file's directory holds besides it, given its bytes


# --- the rows -------------------------------------------------------------------------------------------------------

def _feedback_state(d, path, data):
    from toolkit import feedback_state
    return feedback_state.StateRecord(path, _source(d)).read().read


def _capability_record(d, path, data):
    from toolkit import capability_record
    store = capability_record.Store(path, b's' * 32, _source(d))
    entry = {'id': 'm', 'model_id': 'model-1', 'endpoint': 'https://provider.example/m', 'adapter_version': 'a-v1'}
    verified = store.verified_at(entry, 'a' * 64)
    return 'verified' if verified else ('unreadable, probed as usual' if store.problem else 'no record, probed as usual')


def _unusable(read, refusal=None):
    """The outcome of a reader that raises refusal (control.RecordUnusable unless named) when the file cannot be used:
    whether it said the file does not exist, or that it cannot be read; anything else (read, or refused as malformed)
    is named as it is."""
    from toolkit import control
    try:
        read()
    except refusal or control.RecordUnusable as e:
        text = str(e)
        if 'does not exist' in text:
            return 'unusable: does not exist'
        if 'cannot be read' in text or 'is not a path' in text:
            return 'unusable: cannot be read'
        return f'unusable: {text}'
    return 'read'


def _authorization(d, path, data):
    from toolkit import authorization
    return _unusable(lambda: authorization.read(path, digest_of(data), _source(d)), authorization.AuthorizationUnusable)


def _confirmation_list(d, path, data):
    from toolkit import confirmation
    return _unusable(lambda: confirmation.read(path, digest_of(data), _source(d)))


def _salt(d, path, data):
    from toolkit import secrets_scan
    return _unusable(lambda: secrets_scan.read_salt(path, digest_of(data), _source(d)))


def _build_recipe(d, path, data):
    from toolkit import e1
    recipe, blocked = e1.load_recipe(path.parent)
    if blocked is None:
        return 'read'
    kind = 'does not exist' if blocked.reason.startswith('no BuildRecipe') else \
        'cannot be read' if 'cannot be read' in blocked.reason else blocked.reason
    return f'blocked at {blocked.step}: {kind}'


def _kind(text):
    """What a refusal's message says of the file: that it does not exist, that it cannot be read, or what else."""
    if 'missing or unreadable' in text:  # what the seal check says of seal.json itself, whichever it is
        return 'cannot be read'
    if 'does not exist' in text or 'is missing' in text:
        return 'does not exist'
    if any(said in text for said in ('cannot be read', 'is not a path', 'not valid JSON', 'unreadable')):
        return 'cannot be read'
    return text.strip()


def _seal(d, path, data):
    from toolkit import scan_cli
    problems = scan_cli.seal_problems(path.parent)
    return 'the seal does not hold' if problems else 'the seal holds'


def _scan_manifest(d, path, data):
    import io
    from toolkit import scan_cli
    err = io.StringIO()
    code = scan_cli.main(['--manifest', str(path), '--out', str(d / 'out')], io.StringIO(), err)
    return f'refused ({code}): {_kind(err.getvalue())}' if code else 'started'


def _ground_truth(d, path, data):
    import io
    from toolkit import acceptance
    err = io.StringIO()
    code = acceptance.main(['--ground-truth', str(path), '--out', str(d / 'out')], io.StringIO(), err)
    return f'refused ({code}): {_kind(err.getvalue())}' if code == acceptance.EXIT_REFUSED else f'exit {code}'


# The candidate declarations file and its decisions are read in a sealed report directory, as the command line wrote it.
_SEALED = []


def _sealed_report():
    """A sealed report directory with a candidate declarations file, made once for every cell that needs one."""
    if not _SEALED:
        import atexit
        import shutil
        from toolkit.tests.test_declaration_decisions import sealed_report
        work = tempfile.mkdtemp()
        atexit.register(shutil.rmtree, work, ignore_errors=True)
        _SEALED.append(sealed_report(work))
    return _SEALED[0]


def _a_sealed_directory_for(directory, data):
    """directory as a report directory whose seal covers the candidate declarations file with these bytes, or no
    such file when data is None: the seal holds, so what is tried is the reading of the file itself."""
    import json
    from toolkit import scan_cli
    made = _sealed_report()
    files = {}
    for name in (scan_cli.REPORT_JSON, scan_cli.REPORT_MARKDOWN):
        body = (made / name).read_bytes()
        (directory / name).write_bytes(body)
        files[name] = digest_of(body)
    if data is not None:
        files[scan_cli.PROPOSED] = digest_of(data)
    from toolkit import journal
    seal = {'sealed_at': '2026-12-19T00:00:00Z', 'files': files}
    seal['mac'] = journal.mac(_seal_key(), seal)  # made with the run's key: the tool checks it (#218)
    (directory / scan_cli.SEAL).write_text(json.dumps(seal), encoding='utf-8')


def _seal_key():
    """The key of the seal of the sealed report directory: from the secret salt of the manifest of its run."""
    import json
    from toolkit import scan_cli
    return scan_cli.journal_key(json.loads(_scan_manifest_of_sealed().read_text(encoding='utf-8')))


def _scan_manifest_of_sealed():
    return _sealed_report().parent / 'manifest.json'  # where sealed_report() writes the manifest of its run


def _decisions_tool(proposals, record):
    import io
    from toolkit import declaration_decisions
    from toolkit.tests.test_declaration_decisions import PROJECT
    out, err = io.StringIO(), io.StringIO()
    code = declaration_decisions.main(['list', '--proposals', str(proposals), '--record', str(record),
                                       '--project', str(PROJECT), '--manifest', str(_scan_manifest_of_sealed())],
                                      out, err)
    return 'listed' if code == 0 else f'refused ({code}): {_kind(err.getvalue())}'


def _candidate_declarations(d, path, data):
    return _decisions_tool(path, d / 'decisions.json')


def _declaration_decisions(d, path, data):
    from toolkit import scan_cli
    return _decisions_tool(_sealed_report() / scan_cli.PROPOSED, path)


def _review(d, *argv):
    import io
    from toolkit import review
    from toolkit.tests.test_review import FakePlatform
    out, err = io.StringIO(), io.StringIO()
    code = review.main([*argv, '--repo', 'owner/reviews', '--project', str(_source(d))],
                       {'MAZ_REVIEW_GITHUB_TOKEN': 'token-for-tests'}, lambda repo, token: FakePlatform(), out, err)
    return 'done' if code == 0 else f'failed ({code}): {_kind(err.getvalue())}'


def _kept_review_record(d):
    from toolkit import control
    from toolkit.tests.test_review import record
    path = d / 'kept' / 'review-record.json'
    control.write(path, {**record(issue=7), 'platform': 'github'}, _source(d))
    return path


def _report_to_publish(d, path, data):
    return _review(d, 'publish', '--record', str(_kept_review_record(d)), '--report', str(path))


def _review_record(d, path, data):
    import json
    from toolkit.tests.test_review import valid_report
    report = d / 'report.json'
    report.write_text(json.dumps(valid_report()), encoding='utf-8')
    return _review(d, 'publish', '--record', str(path), '--report', str(report))


def _review_roles(d, path, data):
    return _review(d, 'sync', '--record', str(_kept_review_record(d)), '--roles', str(path),
                   '--roles-digest', digest_of(data))


def _a_sealed_directory_with_the_report(directory, data):
    """directory as a run's sealed output directory, its seal over report.json with these bytes (or listing it when
    there is none, as the command line's seal does): what is tried is the report itself."""
    import json
    from toolkit import scan_cli
    made = _sealed_report()
    body = (made / scan_cli.REPORT_MARKDOWN).read_bytes()
    (directory / scan_cli.REPORT_MARKDOWN).write_bytes(body)
    files = {scan_cli.REPORT_MARKDOWN: digest_of(body), scan_cli.REPORT_JSON: digest_of(data)}
    (directory / scan_cli.SEAL).write_text(json.dumps({'sealed_at': '2026-12-19T00:00:00Z', 'files': files}),
                                           encoding='utf-8')


def _report_for_acceptance(d, path, data):
    import io
    import json
    from toolkit import acceptance
    from toolkit.tests.test_acceptance import truth
    ground_truth = d / 'truth.json'
    ground_truth.write_text(json.dumps(truth(fixed=('control', {'R1': 'passed'}))), encoding='utf-8')
    err = io.StringIO()
    code = acceptance.main(['--ground-truth', str(ground_truth), '--report', f'fixed={path.parent}',
                            '--out', str(d / 'out')], io.StringIO(), err)
    return f'refused ({code}): {_kind(err.getvalue())}' if code == acceptance.EXIT_REFUSED else f'exit {code}'


def _source(d):
    """The source under test of a row's run: apart from the control zone the file is in."""
    source = d / 'source'
    source.mkdir(exist_ok=True)
    return source


ROWS = (
    Row('report.json for acceptance', '〈定義：v0.1 驗收〉 命令列: 報告不存在、與封存紀錄不符或讀不出來時拒絕',
        _report_for_acceptance, when_missing='refused (2): does not exist',
        when_unreadable='refused (2): cannot be read', filename='report.json',
        setup=_a_sealed_directory_with_the_report),
    Row('candidate declarations file', '〈定義：候選測試宣告的確認紀錄〉 寫入: 檔案讀不出來時整次不寫入', _candidate_declarations,
        when_missing='refused (1): does not exist', when_unreadable='refused (1): cannot be read',
        filename='candidate-declarations.json', setup=_a_sealed_directory_for),
    Row('declaration decisions record', '〈定義：候選測試宣告的確認紀錄〉 檢視; 既有的紀錄讀不出來', _declaration_decisions,
        when_missing='listed', when_unreadable='refused (1): cannot be read'),
    Row('report.json to publish', '〈定義：覆核紀錄〉 工單: 報告不存在、讀不出來時一張都不開', _report_to_publish,
        when_missing='failed (1): does not exist', when_unreadable='failed (1): cannot be read'),
    Row('review record', '〈定義：覆核紀錄〉 建立與遺失; 讀不出來時不同步、不開立工單', _review_record,
        when_missing='failed (1): does not exist', when_unreadable='failed (1): cannot be read'),
    Row('review roles record', '〈定義：覆核紀錄〉 角色: 讀不出來或格式不符時不使用，同步不執行', _review_roles,
        when_missing='failed (1): does not exist', when_unreadable='failed (1): cannot be read'),
    Row('ScanManifest', '〈定義：命令列入口〉 開始前拒絕: 不存在、讀不出來時不啟動環境、不寫報告', _scan_manifest,
        when_missing='refused (2): does not exist', when_unreadable='refused (2): cannot be read'),
    Row('acceptance ground truth', '〈定義：v0.1 驗收〉 命令列: 基準答案不存在、讀不出來時拒絕', _ground_truth,
        when_missing='refused (2): does not exist', when_unreadable='refused (2): cannot be read'),
    Row('seal.json', '〈定義：最低證據包的項目〉 封存: 封存紀錄讀不出來是封存不成立', _seal,
        when_missing='the seal does not hold', when_unreadable='the seal does not hold', filename='seal.json'),
    Row('BuildRecipe', '〈定義：建置配方最低內容〉 讀取配方: 不存在或讀不出來時在建置配方步驟受阻', _build_recipe,
        when_missing='blocked at recipe: does not exist', when_unreadable='blocked at recipe: cannot be read',
        filename='build-recipe.json'),
    Row('test authorization record', '〈定義：測試授權紀錄〉 摘要不符、檔案遺失或讀不出來時不執行', _authorization,
        when_missing='unusable: does not exist', when_unreadable='unusable: cannot be read'),
    Row('confirmation list', '〈定義：確認清單〉 保存位置: 讀不出來時不使用', _confirmation_list,
        when_missing='unusable: does not exist', when_unreadable='unusable: cannot be read'),
    Row('project secret salt', '〈定義：機密掃描與遮罩〉 佔位符: 須具備可用的 secret_salt', _salt,
        when_missing='unusable: does not exist', when_unreadable='unusable: cannot be read'),
    Row('feedback state record', '〈定義：觀測紀錄〉 跨輪狀態', _feedback_state,
        when_missing='absent', when_unreadable='unreadable'),
    Row('capability verification record', '〈定義：模型審查的最小路徑〉 紀錄不擋執行', _capability_record,
        when_missing='no record, probed as usual', when_unreadable='unreadable, probed as usual'),
)


class EachFileAgainstEachBadFile(unittest.TestCase):
    def outcome(self, row, bad):
        with tempfile.TemporaryDirectory() as name:
            d = Path(name)
            control = d / 'control'
            control.mkdir()
            path, data = bad.make(control, row.filename, row.setup)
            try:
                return row.read(d, path, data)
            finally:
                for p in (control / 'sub', control / row.filename):
                    if p.exists():
                        p.chmod(0o700)

    def test_every_cell_is_what_spec_md_says(self):
        for row in ROWS:
            for bad in (MISSING, *UNREADABLE):
                if bad.needs_permissions and ROOT:
                    continue
                expected = row.when_missing if bad is MISSING else row.when_unreadable
                with self.subTest(row=row.name, file=bad.name, spec=row.spec):
                    self.assertEqual(self.outcome(row, bad), expected)


if __name__ == '__main__':
    unittest.main()
