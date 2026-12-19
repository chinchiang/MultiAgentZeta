"""How the toolkit reads a JSON file (〈定義：JSON 檔的巢狀上限〉), checked over its source: through transport.read_json
or read_json_file, which hold the fixed nesting limit and tell a file that is not there from one that cannot be read.

Three patterns read a file the other way and are problems, outside the listed exceptions:
- json.loads / json.load over a read_text, read_bytes or open: no nesting limit, and RecursionError on a deep file.
- .exists() / .is_file() in a function that reads JSON: False also for a file that is there but cannot be reached.
- except FileNotFoundError: transport.MISSING is what says there is no file (ENOENT and ENOTDIR).
"""
import ast
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

FILE_READS = {'read_text', 'read_bytes', 'open'}  # what puts a file's text or bytes in hand
JSON_READS = {'read_json', 'read_json_file'}  # transport's, which hold the limit; json.loads / json.load besides


@dataclass(frozen=True)
class Problem:
    path: Path
    line: int
    rule: str  # unbounded-json-read, exists-before-json-read or file-not-found
    scope: str  # the function it is in, or the module-level name it is assigned to: what an exception names

    def __str__(self):
        return f'{self.path}:{self.line} {self.rule} (in {self.scope})'


def _name(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None


def _is_json_call(call):
    f = call.func
    return (isinstance(f, ast.Attribute) and f.attr in ('loads', 'load')
            and isinstance(f.value, ast.Name) and f.value.id == 'json')


def _calls(node, inner=True):
    """The calls under node; with inner False, not those inside a function or class defined under it."""
    out, todo = [], list(ast.iter_child_nodes(node))
    while todo:
        n = todo.pop()
        if not inner and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, ast.Call):
            out.append(n)
        todo.extend(ast.iter_child_nodes(n))
    return out


def _scopes(tree):
    """(scope name, node) for each function, at any depth, and each top-level statement outside them."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, node
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target] if isinstance(stmt, ast.AnnAssign) else []
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        yield (names[0] if names else '<module>'), stmt


def read_problems(path):
    """Where the file at path reads a JSON file another way than transport's, as Problems ordered by line."""
    tree = ast.parse(Path(path).read_text(encoding='utf-8'), filename=str(path))
    found = []
    for scope, node in _scopes(tree):
        calls = _calls(node, inner=False)
        for c in calls:
            if _is_json_call(c) and any(_name(x) in FILE_READS for a in c.args for x in [a, *_calls(a)]
                                         if isinstance(x, ast.Call)):
                found.append(Problem(path, c.lineno, 'unbounded-json-read', scope))
        if any(_is_json_call(c) or _name(c) in JSON_READS for c in calls):
            for c in calls:
                f = c.func
                if (isinstance(f, ast.Attribute) and f.attr in ('exists', 'is_file')
                        and not (isinstance(f.value, ast.Name) and f.value.id == 'transport')):
                    found.append(Problem(path, c.lineno, 'exists-before-json-read', scope))
        handlers = [n for n in ast.walk(node) if isinstance(n, ast.ExceptHandler) and n.type is not None]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nested = {id(h) for d in ast.walk(node) if d is not node and isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef))
                      for h in ast.walk(d) if isinstance(h, ast.ExceptHandler)}
            handlers = [h for h in handlers if id(h) not in nested]
        for h in handlers:
            names = {n.id for n in ast.walk(h.type) if isinstance(n, ast.Name)}
            names |= {n.attr for n in ast.walk(h.type) if isinstance(n, ast.Attribute)}
            if 'FileNotFoundError' in names:
                found.append(Problem(path, h.lineno, 'file-not-found', scope))
    return sorted(set(found), key=lambda p: (p.line, p.rule))


class TheCheckItself(unittest.TestCase):
    """Each pattern is found where it is written, and the way the toolkit reads is not."""

    def problems(self, source):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = Path(d.name) / 'sample.py'
        path.write_text(source, encoding='utf-8')
        return [(p.rule, p.scope) for p in read_problems(path)]

    def test_an_unbounded_read_of_a_file_is_found_and_read_json_is_not(self):
        self.assertEqual(self.problems(
            'import json\n'
            'SCHEMA = json.loads(open("s.json").read())\n'
            'def load(path):\n'
            '    return json.loads(path.read_text(encoding="utf-8"))\n'
            'def raw(path):\n'
            '    return json.loads(path.read_bytes().decode("utf-8"))\n'), [
            ('unbounded-json-read', 'SCHEMA'), ('unbounded-json-read', 'load'), ('unbounded-json-read', 'raw')])
        self.assertEqual(self.problems(
            'import json\n'
            'from toolkit import transport\n'
            'def load(path):\n'
            '    return transport.read_json(path)\n'
            'def reply(body):\n'
            '    return json.loads(body)\n'), [])  # a reply body is no file: transport.loads_bounded has it

    def test_a_look_for_the_file_before_reading_its_json_is_found_and_transport_exists_is_not(self):
        self.assertEqual(self.problems(
            'from toolkit import transport\n'
            'def load(path):\n'
            '    if not path.exists():\n'
            '        return None\n'
            '    return transport.read_json(path)\n'
            'def recipe(path):\n'
            '    return transport.read_json(path) if path.is_file() else None\n'), [
            ('exists-before-json-read', 'load'), ('exists-before-json-read', 'recipe')])
        self.assertEqual(self.problems(
            'from toolkit import transport\n'
            'def load(path):\n'
            '    return transport.read_json(path) if transport.exists(path) else None\n'
            'def digest(path):\n'
            '    return path.read_bytes() if path.exists() else None\n'), [])  # no JSON read in it

    def test_a_catch_of_file_not_found_is_found_and_transport_missing_is_not(self):
        self.assertEqual(self.problems(
            'def a(path):\n'
            '    try:\n'
            '        return path.read_bytes()\n'
            '    except FileNotFoundError:\n'
            '        return None\n'
            'def b(path):\n'
            '    try:\n'
            '        return path.read_bytes()\n'
            '    except (FileNotFoundError, UnicodeDecodeError):\n'
            '        return None\n'), [('file-not-found', 'a'), ('file-not-found', 'b')])
        self.assertEqual(self.problems(
            'from toolkit import transport\n'
            'def a(path):\n'
            '    try:\n'
            '        return path.read_bytes()\n'
            '    except transport.MISSING:\n'
            '        return None\n'), [])


TOOLKIT = Path(__file__).resolve().parents[1]
REPO = TOOLKIT.parent

# (file, scope) → why it reads that way. Only what the toolkit ships with it: no person gives it at run time, and
# version control and these tests answer for it (〈定義：JSON 檔的巢狀上限〉 工具包隨附的檔案不在此列).
SCHEMA = 'a JSON Schema in toolkit/schemas, shipped with the toolkit'
MATRIX = 'the support matrix the toolkit ships (toolkit/support-matrix.json)'
EXCEPTIONS = {
    ('toolkit/authorization.py', 'SCHEMA'): SCHEMA,
    ('toolkit/declaration_decisions.py', 'SCHEMA'): SCHEMA,
    ('toolkit/model_review.py', 'OUTPUT_SCHEMA'): SCHEMA,
    ('toolkit/report.py', 'SCHEMA'): SCHEMA,
    ('toolkit/review.py', 'SCHEMA'): SCHEMA,
    ('toolkit/review.py', 'ROLES_SCHEMA'): SCHEMA,
    ('toolkit/e1.py', 'load_matrix'): MATRIX,
    ('toolkit/tools/check_docker_engine.py', 'main'): MATRIX + ', read by a check CI runs',
    ('toolkit/tools/check_rust_toolchain.py', 'main'): MATRIX + ', read by a check CI runs',
    ('toolkit/tools/pull_build_images.py', 'main'): MATRIX + ' (matrix_path defaults to it; tests give a copy)',
    ('toolkit/model_registry.py', 'load_registry'): 'the model registry the toolkit ships; no caller names another',
    ('toolkit/model_review.py', 'load_checklist'): 'the review checklist the toolkit ships; no caller names another',
    ('toolkit/tools/rtm.py', 'parse_v01_requirements'): 'docs/toolkit/tools/groups.json, a file of this repository',
    ('toolkit/scan_cli.py', 'seal_problems'): 'which files the seal must cover: a report directory that cannot be '
                                              'searched fails on seal.json, read with transport, before this matters',
    ('toolkit/tools/env_tests.py', 'read_lock'): 'its own lock file, plain text, not a JSON file',
    ('toolkit/tools/env_tests.py', 'lock_held'): 'its own lock file, plain text, not a JSON file',
}


def toolkit_problems():
    """Every Problem in the toolkit's code, its tests aside."""
    return [p for f in sorted(TOOLKIT.rglob('*.py')) if 'tests' not in f.relative_to(TOOLKIT).parts
            for p in read_problems(f)]


def _key(problem):
    return problem.path.relative_to(REPO).as_posix(), problem.scope


class TheToolkit(unittest.TestCase):
    def test_every_json_file_it_reads_goes_through_transport(self):
        left = [str(p) for p in toolkit_problems() if _key(p) not in EXCEPTIONS]
        self.assertEqual(left, [], 'read it with transport.read_json or read_json_file, look for it with '
                                   'transport.exists, catch transport.MISSING; or, for a file the toolkit ships, '
                                   'add it to EXCEPTIONS with the reason')


    def test_every_exception_still_names_a_read_of_that_kind(self):
        found = {_key(p) for p in toolkit_problems()}
        self.assertEqual(sorted(k for k in EXCEPTIONS if k not in found), [],
                         'no longer read that way: remove it from EXCEPTIONS')


if __name__ == '__main__':
    unittest.main()
