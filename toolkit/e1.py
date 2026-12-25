"""E1 environment module: a local Supabase stack prepared from a confirmed BuildRecipe.

Interface:
  prepare(project_dir, matrix=None) -> Ready | Blocked
  reset(env) -> Ready | Blocked
  destroy(env) -> [what is left]
  clear(project_dir, matrix=None) -> 'absent' | 'removed'
  stopping() -> bool

Each BuildRecipe step (〈定義：建置配方最低內容〉) either succeeds or returns
Blocked(step, reason, detail) with the table's failure handling; a stack that was
started is stopped again before Blocked is returned. Ready.profile is the
EnvironmentProfile: JSON-serializable and free of credentials. Ready.env holds
the live handles (API URL, per-identity tokens) and never leaves the control area.

Runs where Docker runs (WSL/Linux). The Supabase CLI is found via MAZ_SUPABASE_BIN
or PATH and must match the support matrix's binary digest.
"""
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

from toolkit import declaration_map, forward, image_guard, kong_image, sandbox, transport

RECIPE_FILE = 'build-recipe.json'
SUPPORT_MATRIX = Path(__file__).with_name('support-matrix.json')
TOOL_ENV = {'supabase-cli': 'MAZ_SUPABASE_BIN'}
TOOL_EXE = {'supabase-cli': 'supabase'}

# 〈定義：E1 隔離〉 一台宿主機一個環境 (#117): the stack's containers are named after the project and its host entry
# listens on fixed ports of 127.0.0.1, so a second stack on the same Docker host would take the first one down.
# One run at a time holds the E1 environment, from the build sandbox to the check after destroy; the kernel lets
# go of the lock when the holding process ends, however it ends.
LOCK_PATH = Path(tempfile.gettempdir()) / 'maz-e1.lock'
_host = {'fd': None, 'holders': 0}  # within one process the lock is counted, not taken again
_stopping = [0]

# 〈定義：建置配方最低內容〉: each step and its required settings.
RECIPE_STEPS = {
    'source_build': ('source_digest', 'lockfiles', 'tools', 'build_commands', 'resources', 'download_policy'),
    'service_init': ('services', 'migrations', 'extensions'),
    'test_data': ('seed', 'tenants', 'accounts', 'roles', 'sharing_exceptions', 'related_resources', 'markers',
                  'synthetic_statement'),
    'auth': ('identities', 'token_transport', 'token_refresh', 'expiry_revocation_check'),
    'health': ('services_up', 'legit_operations'),
    'snapshot_reset': ('seed_version', 'reset_scope', 'reset_check', 'cleanup'),
}

ANON_PATH = 'anon API key in the apikey header -> data API (/rest/v1), role anon'
USER_PATH = ('password grant at /auth/v1/token -> access token in the Authorization: Bearer header '
             '-> data API (/rest/v1), role authenticated, RLS applies')


@dataclass(frozen=True)
class Blocked:
    """Preparation stopped; step names the BuildRecipe step that failed. detail keeps tool output. measure is
    what was attempted up to there (〈定義：環境建置的量測〉); None when the recipe itself could not be used."""
    step: str
    reason: str
    detail: str = ''
    measure: dict | None = None


# 〈定義：環境建置的量測〉 (TK-ENV-006): the parts of a preparation that are counted, each on its own.
MEASURED = ('build', 'initialization', 'test_data', 'health', 'recovery')


def new_measure(recipe=None):
    """Nothing attempted yet: attempts and successes of each part, and of each identity the toolkit logs in."""
    identities = [i['name'] for i in (recipe or {}).get('auth', {}).get('identities', [])
                  if i.get('email') and not login_problem(i)]
    return {**{part: {'attempts': 0, 'successes': 0} for part in MEASURED},
            'authentication': {name: {'attempts': 0, 'successes': 0} for name in identities}}


def _measured(count, action, *args):
    """Run one counted attempt: it is a success only if the action returns."""
    count['attempts'] += 1
    result = action(*args)
    count['successes'] += 1
    return result


@dataclass
class Environment:
    """Live handles of a prepared stack. Holds tokens: keep inside the control area."""
    project_dir: Path
    project_id: str
    recipe: dict
    cli: str
    api_url: str = ''
    anon_key: str = ''
    tokens: dict = field(default_factory=dict)  # identity name -> {'access_token', 'refresh_token'}
    observer: dict = field(default_factory=dict)  # {'role', 'password'}; control area only (TK-IDN-005)
    api_keys: dict = field(default_factory=dict)  # public API key format -> key
    usable: bool = True
    relays: list = field(default_factory=list)  # forward.Relay: the host's way into the internal network
    session_lifetimes: dict = field(default_factory=dict)  # identity name -> seconds its session lives (TK-SEC-009)
    measure: dict = field(default_factory=lambda: new_measure())  # 〈定義：環境建置的量測〉, over prepare and resets
    isolation: dict = field(default_factory=dict)  # 〈定義：E1 隔離〉: what was checked after the last start
    build: dict | None = None  # 〈定義：建置沙盒〉: the record of the build commands; None when the recipe has none
    image_registry: str = ''  # reserved local namespace shared by the four verified images
    image_sources: dict = field(default_factory=dict)  # approved pull references, separate from CLI lookup keys
    image_ids: dict = field(default_factory=dict)  # immutable IDs verified before the CLI starts services
    holds_host: bool = False  # this environment holds the host's E1 lock until it is destroyed
    credentials: dict = field(default_factory=dict)  # 〈定義：E1 隔離〉 堆疊憑證: this run's own; control area only

    @property
    def network(self):
        return f'maz_e1_{self.project_id}'


@dataclass(frozen=True)
class Ready:
    profile: dict
    env: Environment


class _Stop(Exception):
    def __init__(self, blocked):
        super().__init__(blocked.reason)
        self.blocked = blocked


class _CommandFailed(Exception):
    """A database or container command did not complete: it failed, timed out or could not be started."""


def _step(name, action, *args):
    """Run one BuildRecipe step. A command that does not complete blocks that step (TK-ENV-004,
    〈定義：建置配方最低內容〉 失敗時處理) instead of leaving prepare() or reset() as an exception."""
    try:
        return action(*args)
    except _CommandFailed as e:
        raise _Stop(Blocked(name, f'a command of this step did not complete: {type(e.__cause__ or e).__name__}',
                            str(e))) from e


# --- recipe and source ----------------------------------------------------------

# 〈定義：必要輸入〉 部署資訊, besides the build method (source_build) and the external services
# (service_init.services): the names of the environment variables the application needs, never their values,
# and the test substitutes of its external services. Both are stated, as an empty list when there are none.
DEPLOYMENT = ('environment_variables', 'test_substitutes')
SUBSTITUTE_FIELDS = ('service', 'substitute')


def deployment_problem(recipe):
    """Why the deployment information of a recipe cannot be used, or None. A name of an environment variable is
    a name: anything with a value in it is refused, so that no secret is written into a recipe (TK-IDN-005)."""
    deployment = recipe['deployment']
    names = deployment['environment_variables']
    if not _is_list_of(_NAME, names):
        return ('deployment.environment_variables must list variable names only (letters, digits and underscores): '
                'a recipe never holds a value')
    substitutes = deployment['test_substitutes']
    if not (isinstance(substitutes, list) and all(
            isinstance(s, dict) and all(_filled(s.get(f)) for f in SUBSTITUTE_FIELDS) for s in substitutes)):
        return 'deployment.test_substitutes must list objects with ' + ' and '.join(SUBSTITUTE_FIELDS)
    return None


def deployment_differences(recipe):
    """〈定義：必要輸入〉 部署資訊 標示環境差異: what the E1 stack does not give the application, from what its recipe
    declares. The stack runs no application process, so no declared variable is set in it."""
    deployment = recipe['deployment']
    return [f'environment variable {name} is declared by the application and is not set in this stack: what '
            f'depends on it is not exercised' for name in deployment['environment_variables']] + [
            f'external service {s["service"]} is replaced by the test substitute {s["substitute"]}: its real '
            f'behaviour is not verified' for s in deployment['test_substitutes']]


def recipe_problems(recipe):
    """Missing steps and settings of a BuildRecipe, as 'step' or 'step.setting'."""
    if not isinstance(recipe, dict):
        return ['recipe must be a JSON object']
    problems = []
    for step, settings in {**RECIPE_STEPS, 'deployment': DEPLOYMENT}.items():
        if not isinstance(recipe.get(step), dict):
            problems.append(step)
            continue
        problems += [f'{step}.{s}' for s in settings if s not in recipe[step]]
    return problems


# 〈定義：建置配方最低內容〉 資料庫命令中的配方值: the only recipe values that reach SQL the provisioning
# identity runs. A table is a plain identifier, optionally schema-qualified; an email has no quote,
# backslash, space or control character.
_SQL_IDENTIFIER = r'[A-Za-z_][A-Za-z0-9_]*'
_NAME = re.compile(_SQL_IDENTIFIER)
_TABLE = re.compile(rf'{_SQL_IDENTIFIER}(\.{_SQL_IDENTIFIER})?')
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")


def _is_list_of(pattern, values):
    return isinstance(values, list) and all(isinstance(v, str) and pattern.fullmatch(v) for v in values)


def sql_value_problem(recipe):
    """(step, reason) for the first recipe value that would reach a database command without being a plain
    table name or email address (〈定義：建置配方最低內容〉, TK-ENV-004), or None. The values are never escaped
    into shape: a recipe that needs escaping is refused."""
    if not _is_list_of(_NAME, recipe['test_data']['related_resources']):
        return 'test_data', ('related_resources must list plain table names of the public schema '
                             '(letters, digits and underscores)')
    observer = recipe.get('observer')
    if observer is not None and not (isinstance(observer, dict) and _is_list_of(_TABLE, observer.get('select_on', []))):
        return 'auth', 'observer.select_on must list plain table names, optionally schema-qualified'
    identities = recipe['auth']['identities']
    if not (isinstance(identities, list) and all(isinstance(i, dict) and isinstance(i.get('name'), str)
                                                 for i in identities)):
        return 'auth', 'identities must be a list of objects, each with a name'
    emails = [i['email'] for i in identities if i.get('email')]
    if not _is_list_of(_EMAIL, emails):
        return 'auth', 'an identity email must be a plain email address without quotes or spaces'
    unstated = [i['name'] for i in identities if i.get('email') and not (isinstance(i.get('login'), str) and i['login'].strip())]
    if unstated:  # 〈定義：認證與登入方式〉: the way an identity logs in is stated, never guessed
        return 'auth', f'identities {", ".join(unstated)} do not state how they log in (login); it is not guessed'
    return None


# 〈定義：認證與登入方式〉 (TK-ENV-005): the one way of logging in this version automates, in the E1 stack's own
# auth service. Every other way (SSO, OAuth, multi-factor, anything by hand) needs a person: the identity
# is blocked, and no other identity or way of logging in stands in for it.
AUTOMATED_LOGIN = 'password'
UNVERIFIED_AUTHENTICATION = (
    'authentication goes through the local auth service of the E1 stack by password: the production identity '
    "provider's SSO or OAuth configuration, multi-factor authentication and third-party identities are not "
    'verified (TK-ENV-005)')


def login_problem(identity):
    """Why an identity of the recipe is not logged in by the toolkit, or None (TK-ENV-005)."""
    if 'email' not in identity or identity['login'] == AUTOMATED_LOGIN:
        return None
    return (f'login {identity["login"]!r} needs a person or is not automated in this version; the identity is not '
            f'logged in and nothing stands in for it')


# TK-SBX-012 [R59]: the names reserved for testing and documentation, where no real mailbox can exist.
RESERVED_TLDS = ('test', 'example', 'invalid', 'localhost')
RESERVED_DOMAINS = ('example.com', 'example.net', 'example.org')
STATEMENT_FIELDS = ('method', 'confirmed_by', 'confirmed_at')  # TK-SBX-011: 產生方式, 確認者, 確認時間
EXCEPTION_FIELDS = ('account', 'reason', 'confirmed_by', 'confirmed_at')  # TK-SBX-012 網域例外


def in_reserved_domain(email):
    """Whether an email address is in a domain reserved for testing (TK-SBX-012)."""
    domain = email.rpartition('@')[2].lower().rstrip('.')
    return bool(domain) and (domain.rpartition('.')[2] in RESERVED_TLDS
                             or any(domain == d or domain.endswith('.' + d) for d in RESERVED_DOMAINS))


def _filled(value):
    return isinstance(value, str) and bool(value.strip())


def test_data_problem(project_dir, recipe):
    """Why the test data of a recipe may not be used, or None (TK-SBX-011, TK-SBX-012): the statement that it is
    synthetic, by a person, with every field; every test account in a reserved domain unless a complete domain
    exception names it; the seed file inside the source under test, which no exception waives. Whether the data
    is synthetic is the confirmer's statement, never inferred here (TK-SCP-003)."""
    td = recipe['test_data']
    statement = td['synthetic_statement']
    if not isinstance(statement, dict):
        return 'synthetic_statement must be an object with ' + ', '.join(STATEMENT_FIELDS)
    missing = [f for f in STATEMENT_FIELDS if not _filled(statement.get(f))]
    if missing:
        return 'synthetic_statement lacks ' + ', '.join(missing)
    exceptions = td.get('domain_exceptions', [])
    if not isinstance(exceptions, list):
        return 'domain_exceptions must be a list'
    for i, e in enumerate(exceptions):
        lacking = list(EXCEPTION_FIELDS) if not isinstance(e, dict) else [f for f in EXCEPTION_FIELDS if not _filled(e.get(f))]
        if lacking:
            return f'domain_exceptions[{i}] lacks {", ".join(lacking)}; an incomplete exception exempts nothing'
    exempt = {e['account'] for e in exceptions}
    accounts = td['accounts']
    if not (isinstance(accounts, list) and all(isinstance(a, str) for a in accounts)):
        return 'accounts must be a list of email addresses'
    emails = accounts + [i['email'] for i in recipe['auth']['identities'] if i.get('email')]
    outside = sorted({a for a in emails if a not in exempt and not in_reserved_domain(a)})
    if outside:
        return (f'test accounts outside the reserved domains: {", ".join(outside)}; use .test, .example, .invalid, '
                f'.localhost or example.com/.net/.org, or have a person confirm a domain exception')
    seed = td['seed']
    root = Path(project_dir).resolve()
    if not _filled(seed) or root not in (root / seed).resolve().parents:
        return f'the seed file {seed!r} is not inside the source under test; a domain exception does not waive this'
    return None


MODE = 'E1'  # the environment mode this module provides (〈定義：測試授權紀錄〉 environment)


def load_recipe(project_dir):
    """Return (recipe, None) or (None, Blocked)."""
    path = Path(project_dir) / RECIPE_FILE
    try:
        if not transport.exists(path):  # only a recipe that is not there is no recipe
            return None, Blocked('recipe', f'no BuildRecipe ({RECIPE_FILE}); a confirmed recipe must be supplied by a person')
        recipe = transport.read_json(path)
    except OSError as e:  # there, but not readable: 〈定義：建置配方最低內容〉 讀取配方
        return None, Blocked('recipe', f'BuildRecipe cannot be read: {transport.unreadable_reason(e)}')
    except ValueError as e:  # not UTF-8, not JSON, or nested too deeply: unreadable too (〈定義：JSON 檔的巢狀上限〉)
        return None, Blocked('recipe', f'BuildRecipe cannot be read: {e}')
    problems = recipe_problems(recipe)
    if problems:
        return None, Blocked('recipe', 'BuildRecipe is incomplete; missing: ' + ', '.join(problems))
    problem = sql_value_problem(recipe)
    if problem:
        return None, Blocked(*problem)
    problem = deployment_problem(recipe)
    if problem:
        return None, Blocked('recipe', problem)
    problem = test_data_problem(project_dir, recipe) or declaration_map.problem(recipe)
    if problem:
        return None, Blocked('test_data', problem)
    return recipe, None


def source_digest(project_dir):
    """Digest of a sample project's source, for pinning in source_build.source_digest.

    Covers every regular file except the BuildRecipe itself and dot-directories, which
    hold tool state (the Supabase CLI writes supabase/.temp and supabase/.branches).
    Refuses symlinks so untrusted source cannot point outside the project or at device files.
    """
    root = Path(project_dir)
    files = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept_dirs = []
        for d in sorted(dirnames):
            if d.startswith('.'):
                continue
            p = current / d
            if stat.S_ISLNK(p.lstat().st_mode):
                raise ValueError(f'symlink in project source: {p.relative_to(root).as_posix()}')
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            p = current / name
            rel = p.relative_to(root)
            if rel.as_posix() == RECIPE_FILE:
                continue
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f'symlink in project source: {rel.as_posix()}')
            if stat.S_ISREG(st.st_mode):
                files.append((rel, p))
    h = hashlib.sha256()
    for rel, path in sorted(files, key=lambda item: item[0]):
        h.update(rel.as_posix().encode('utf-8') + b'\n')
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return 'sha256:' + h.hexdigest()


def load_matrix(matrix=None):
    if matrix is not None:
        return matrix
    return json.loads(SUPPORT_MATRIX.read_text(encoding='utf-8'))


def _file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _trusted_tool(name, matrix):
    """Path of a tool whose binary digest matches the support matrix, or raise _Stop."""
    entry = matrix.get('tools', {}).get(name)
    if not entry or 'binary_sha256' not in entry:
        raise _Stop(Blocked('source_build', f'tool {name!r} is not in the support matrix'))
    path = os.environ.get(TOOL_ENV.get(name, ''), '') or shutil.which(TOOL_EXE.get(name, name))
    if not path or not Path(path).is_file():
        raise _Stop(Blocked('source_build', f'tool {name!r} not found (set {TOOL_ENV.get(name)} or PATH)'))
    if _file_sha256(path) != entry['binary_sha256']:
        raise _Stop(Blocked('source_build', f'tool {name!r} at {path} does not match the support matrix digest'))
    return path


def _check_source(project_dir, recipe, matrix):
    sb = recipe['source_build']
    try:
        pinned, actual = sb['source_digest'], source_digest(project_dir)
    except (OSError, ValueError) as e:
        raise _Stop(Blocked('source_build', f'cannot compute source_digest: {e}')) from e
    if pinned != actual:
        raise _Stop(Blocked('source_build',
                            f'source_digest does not match the confirmed recipe (pinned {pinned}, found {actual})'))
    if not isinstance(sb['tools'], list) or not sb['tools']:
        raise _Stop(Blocked('source_build', 'tools must list the tools the recipe needs'))
    tools = {name: _trusted_tool(name, matrix) for name in sb['tools']}
    root = Path(project_dir).resolve()
    missing = []
    for f in sb['lockfiles']:
        if not isinstance(f, str) or Path(f).is_absolute() or '..' in Path(f).parts:
            missing.append(f)
            continue
        candidate = root / f
        try:
            st = candidate.lstat()
        except OSError:
            missing.append(f)
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or not _inside(candidate.resolve(), root):
            missing.append(f)
    if missing:
        raise _Stop(Blocked('source_build', f'lockfiles not found: {missing}'))
    return tools


def build_problem(recipe, matrix):
    """〈定義：建置沙盒〉 配方的寫法: why the build commands of a recipe cannot be run as written, or None. The
    commands are text for a shell; the image they run in is one the support matrix pins by digest; the limits
    stay within what a build may have."""
    sb = recipe['source_build']
    commands = sb['build_commands']
    if not isinstance(commands, list) or not all(isinstance(c, str) and c.strip() for c in commands):
        return 'build_commands must be a list of commands, each a non-empty text'
    if not commands:
        return None
    pinned = matrix.get('build_images', {}).get(sb.get('build_image')) if isinstance(sb.get('build_image'), str) else None
    if not pinned or not pinned.get('image') or not str(pinned.get('digest', '')).startswith('sha256:'):
        return ('build commands need build_image, the name of a build image the support matrix pins by digest; '
                f'found {sb.get("build_image")!r}')
    return sandbox.limits(sb['resources'])[1]


def build_runtime(pinned):
    """Bind the sandbox to an immutable runtime, including package updates for Alpine."""
    ref = f'{pinned["image"]}@{pinned["digest"]}'
    if 'compatibility' not in pinned and '/library/alpine:' not in pinned['image']:
        return ref
    try:
        inspect = ['docker', 'image', 'inspect', '--format', '{{.Id}}', ref]
        result = _run(inspect, timeout=60)
        if result.returncode:
            if _run(['docker', 'pull', ref]).returncode:
                raise ValueError('cannot pull base')
            result = _run(inspect, timeout=60)
        if result.returncode:
            raise ValueError('cannot inspect base')
        return kong_image.prepare(_run, result.stdout.strip(), pinned['compatibility'], 'busybox')
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError,
            EOFError, subprocess.SubprocessError) as error:
        raise _Stop(Blocked('source_build', 'cannot verify the sandbox image update', type(error).__name__)) from None


def _build(project_dir, recipe, matrix):
    """Run the recipe's build commands in the sandbox (TK-SBX-008). Returns the build record without the
    commands' output, or None when the recipe has no build command."""
    problem = build_problem(recipe, matrix)
    if problem:
        raise _Stop(Blocked('source_build', problem))
    sb = recipe['source_build']
    if not sb['build_commands']:
        return None
    pinned = matrix['build_images'][sb['build_image']]
    record = sandbox.run(project_dir, f'maz_build_{_project_id(project_dir)}',
                         build_runtime(pinned), sb['build_commands'],
                         sandbox.limits(sb['resources'])[0])
    output = '\n'.join(f'[build command {i}] exit {c["exit_code"]}, limit {c["limit"]}\n{c["output"]}'
                       for i, c in enumerate(record['commands'], 1))
    if not record['removed']:
        record['problem'] = (record['problem'] or 'the build ran') + '; the sandbox container could not be removed'
    if record['problem']:
        raise _Stop(Blocked('source_build', f'the build did not complete in the sandbox: {record["problem"]}',
                            _tail(output)))
    return {**{k: record[k] for k in ('image', 'user', 'network', 'limits', 'not_covered')},
            'commands': [{k: c[k] for k in ('exit_code', 'limit', 'seconds')} for c in record['commands']]}


def _source_build(project_dir, recipe, matrix):
    _step('source_build', _local_docker_env)
    tools = _check_source(project_dir, recipe, matrix)
    return tools, _build(project_dir, recipe, matrix)


# --- processes and HTTP ---------------------------------------------------------

# TK-SBX-009: serialize E1 environments so cases cannot share a reset or seed.
def _take_host():
    """Take the host's E1 lock (#117). Returns None, or why it cannot be had; nothing else is touched."""
    if _host['holders']:
        _host['holders'] += 1
        return None
    try:
        fd = os.open(LOCK_PATH, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    except OSError as e:
        return f'the E1 lock {LOCK_PATH} cannot be opened: {e.strerror or type(e).__name__}'
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        owner = _lock_owner(fd)
        os.close(fd)
        if owner is not None:  # 〈定義：E1 隔離〉 一台宿主機一個環境: any user who can write /tmp can take it
            return (f'the E1 lock {LOCK_PATH} is held, and the file was created by another user ({owner}): either '
                    f'that user runs the E1 environment, or the lock is taken from outside the toolkit')
        return f'another run on this host is using the E1 environment (it holds {LOCK_PATH})'
    _host.update(fd=fd, holders=1)
    return None


def _lock_owner(fd):
    """The user who created the lock file, as 'name (uid n)', or None when it is this process's user."""
    uid = os.fstat(fd).st_uid
    if uid == os.getuid():
        return None
    try:
        import pwd
        return f'{pwd.getpwuid(uid).pw_name} (uid {uid})'
    except (ImportError, KeyError):
        return f'uid {uid}'


def _give_host():
    if not _host['holders']:
        return
    _host['holders'] -= 1
    if not _host['holders']:
        os.close(_host['fd'])
        _host['fd'] = None


def _give_back(env):
    """Let go of the lock an environment holds; once only, however often it is stopped."""
    if env is not None and env.holds_host:
        env.holds_host = False
        _give_host()


_when_stopped = []  # what is to be done once no stack is being stopped any more, each once


@contextlib.contextmanager
def _stopping_stack():
    _stopping[0] += 1
    try:
        yield
    finally:
        _stopping[0] -= 1
        if not _stopping[0]:
            while _when_stopped:
                _when_stopped.pop(0)()


def stopping():
    """Whether a stack is being stopped or destroyed now (#118): the command line does not break into it."""
    return _stopping[0] > 0


def when_stopped(callback):
    """Call `callback` once no stack is being stopped any more: now when none is, else when that ends (#118,
    〈定義：中止與清理〉 強制中斷: the interrupt waits for the stop and comes as soon as it is over). What it raises
    comes out of the stop that ended."""
    if stopping():
        _when_stopped.append(callback)
    else:
        callback()


COMMAND_SECONDS = 900  # how long one stack or docker command may take before the step is blocked
# What a reset may take at most (#120): its `db reset` command is the long part, and it runs under this limit. A run
# that has not seen a reset yet reckons with it; one that has reckons with the longest it saw.
RESET_SECONDS = COMMAND_SECONDS


def _local_docker_env(guard_socket=None):
    """TK-SBX-009. Reject explicit remote settings before the build, network setup or cleanup."""
    child = transport.docker_env()
    if child['DOCKER_HOST'] != transport.LOCAL_DOCKER or child.get('DOCKER_CONTEXT'):
        raise _CommandFailed('E1 image verification requires the default local Docker socket')
    child.pop('SSH_AUTH_SOCK', None)
    if guard_socket:
        child['DOCKER_HOST'] = guard_socket
    return child


def _run(cmd, timeout=COMMAND_SECONDS, stdin=None, *, docker_host=None, registry=None, credentials=None):
    """A command in a session of its own (#118): a Ctrl-C at the terminal reaches the toolkit, which decides
    what to do, and not the command, which would stop halfway. credentials: the run's stack credentials, for a
    Supabase CLI command (〈定義：E1 隔離〉 堆疊憑證); they are passed by name, past the child environment's filter,
    which would drop them for looking like credentials."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin,
                              env=_local_docker_env(docker_host) | (
                                  {'SUPABASE_INTERNAL_IMAGE_REGISTRY': registry} if registry else {}) | {
                                  CREDENTIAL_ENV[k]: v for k, v in (credentials or {}).items()},
                              start_new_session=True)
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError) as e:
        raise _CommandFailed(f'{Path(cmd[0]).name} {cmd[1] if len(cmd) > 1 else ""}: {type(e).__name__}') from e


def _tail(text, lines=40):
    return '\n'.join(text.strip().splitlines()[-lines:])


# 〈定義：E1 隔離〉 堆疊憑證 (TK-ENV-008, TK-IDN-005): the pinned CLI starts every local stack with the same, publicly
# known JWT secret and secret API key, and anyone who has them is service_role on the stack. Each run makes its own,
# hands them to every CLI command by these variables (CLI 2.122.0 reads auth.jwt_secret and auth.secret_key from them
# when the project's config does not set them), and checks after start that the stack uses them. The database
# password cannot be set this way: the CLI keeps its fixed default; the relays admit only this user's processes.
CREDENTIAL_ENV = {'jwt_secret': 'SUPABASE_AUTH_JWT_SECRET', 'secret_key': 'SUPABASE_AUTH_SECRET_KEY'}
CREDENTIAL_STATUS = {'jwt_secret': 'JWT_SECRET', 'secret_key': 'SECRET_KEY'}  # where `supabase status` shows each
_KEY_CHARACTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'


def new_credentials():
    """This run's stack credentials: a JWT secret, and a secret API key of the CLI's own shape
    (sb_secret_, 22 characters, an underscore, 8 characters)."""
    def pick(n):
        return ''.join(secrets.choice(_KEY_CHARACTERS) for _ in range(n))
    return {'jwt_secret': secrets.token_hex(32), 'secret_key': f'sb_secret_{pick(22)}_{pick(8)}'}


def _said(env, text, lines=40):
    """The tail of what a CLI command printed, without this run's stack credentials: `supabase start` and
    `supabase status` print them, and the tail goes into a Blocked detail and so into the report."""
    tail = _tail(text, lines)
    for value in env.credentials.values():
        tail = tail.replace(value, '[stack credential]')
    return tail


def _http(method, url, headers=None, body=None, timeout=15):
    """Return (status, parsed JSON or text); (0, the reason) when there is no reply."""
    try:
        status, raw = transport.http(method, url, headers, body, timeout)
        raw = raw.decode()
    except (transport.RequestTimeout, transport.RequestFailed) as e:
        return 0, str(e)
    try:
        return status, json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return status, raw


def _psql(env, sql):
    """Run SQL as the provisioning identity (postgres, inside the db container)."""
    try:
        r = transport.docker_exec(f'supabase_db_{env.project_id}',
                                  ['psql', '-X', '-U', 'postgres', '-d', 'postgres', '-At', '-v', 'ON_ERROR_STOP=1'],
                                  stdin=sql, timeout=60)
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError) as e:
        raise _CommandFailed(f'psql: {type(e).__name__}') from e
    if r.returncode:
        raise _CommandFailed(_tail(r.stderr or r.stdout))
    return r.stdout


# --- steps ----------------------------------------------------------------------

PROJECT_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$')


def _project_config(project_dir):
    return tomllib.loads((Path(project_dir) / 'supabase' / 'config.toml').read_text(encoding='utf-8'))


def _project_id(project_dir):
    """Validate project_id from untrusted supabase/config.toml before interpolating it into Docker names/filters."""
    try:
        raw = _project_config(project_dir).get('project_id')
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise _Stop(Blocked('service_init', f'could not read supabase/config.toml: {type(e).__name__}')) from e
    if not isinstance(raw, str) or not PROJECT_ID_RE.fullmatch(raw):
        raise _Stop(Blocked('service_init', f'supabase/config.toml project_id {raw!r} must match {PROJECT_ID_RE.pattern}'))
    return raw


def _check_migrations(project_dir, recipe):
    """〈定義：建置配方最低內容〉 服務初始化: verify migrations on disk match the recipe before starting the stack."""
    si = recipe['service_init']
    found = sorted(p.name for p in (project_dir / 'supabase' / 'migrations').glob('*.sql'))
    if found != sorted(si['migrations']):
        raise _Stop(Blocked('service_init', f'migrations on disk {found} differ from the recipe {sorted(si["migrations"])}; '
                                            'migrations are never skipped or added silently'))


_SERVICE_REPOS = {
    'db': 'ghcr.io/supabase/postgres', 'auth': 'ghcr.io/supabase/gotrue',
    'rest': 'ghcr.io/supabase/postgrest', 'kong': 'registry-1.docker.io/library/kong',
}


def _verified_images(matrix):
    """TK-SUP-002. Verify the base image by registry digest before deriving any runtime."""
    services = matrix.get('services')
    if not isinstance(services, dict) or services.keys() != _SERVICE_REPOS.keys():
        raise _CommandFailed('incomplete or unknown E1 service set')
    images = {}
    for service, pin in services.items():
        image = pin.get('image') if isinstance(pin, dict) else None
        digest = pin.get('digest') if isinstance(pin, dict) else None
        if not (isinstance(image, str) and image.rpartition(':')[0] == _SERVICE_REPOS[service]
                and re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*', image.rpartition(':')[2])
                and isinstance(digest, str) and re.fullmatch(r'sha256:[a-f0-9]{64}', digest)):
            raise _CommandFailed(f'invalid image pin for {service}')
        # TK-SUP-002. Tags describe the registry snapshot at review time. Never resolve mutable tags at launch.
        changes = matrix.get('changes')
        if not isinstance(changes, list) or not any(
                isinstance(row, dict) and isinstance(row.get('verified_tags'), dict)
                and row['verified_tags'].get(service) == image
                and isinstance(row.get('pinned'), dict) and row['pinned'].get(service) == digest for row in changes):
            raise _CommandFailed(f'unverified image tag and digest for {service}')
        reference = image_guard.digest_reference(image, digest)
        inspect = ['docker', 'image', 'inspect', '--format', '{{json .}}', reference]
        result = _run(inspect)
        if result.returncode:
            if _run(['docker', 'pull', reference]).returncode:
                raise _CommandFailed(f'cannot fetch the image for {service}')
            result = _run(inspect)
        try:
            data = transport.loads_bounded(result.stdout)
        except ValueError:
            data = None
        if (result.returncode or not isinstance(data, dict) or not isinstance(data.get('RepoDigests'), list)
                or reference not in data['RepoDigests'] or not isinstance(data.get('Id'), str)
                or not re.fullmatch(r'sha256:[a-f0-9]{64}', data['Id']) or data['Id'] in images.values()):
            raise _CommandFailed(f'unverified source, digest or image ID for {service}')
        images[service] = data['Id']
    return images


def _verified_start(env, container):
    """TK-SUP-002. The CLI can address a container by ID or name. Verify its canonical name and image."""
    # The pinned CLI creates an unnamed, auto-removed Auth migration job before the named services.
    # Compare the command inside Docker's template to keep other containers' arguments out of the output.
    fields = ('{{.Name}} {{.Image}}'
              '{{if and .HostConfig.AutoRemove (eq (json .Config.Cmd) `["gotrue","migrate"]`)}}'
              ' {{.Id}} {{index .Config.Labels "com.supabase.cli.project"}} {{.HostConfig.NetworkMode}}{{end}}')
    try:
        actual = _run(['docker', 'inspect', '--type=container', '--format', fields,
                       '--', container], timeout=60)
    except _CommandFailed:
        return False
    if actual.returncode:
        # Supabase CLI 2.122.0, internal/db/reset.restartServices, tolerates 404 for disabled services.
        optional = {f'supabase_{name}_{env.project_id}' for name in ('storage', 'realtime', 'pooler')}
        if container in optional and ('No such container' in actual.stderr or 'No such object' in actual.stderr):
            raise image_guard.AbsentService
        return False
    parts = actual.stdout.split()
    if len(parts) == 5:
        name, image, job_id, project, network = parts
        return (not name.startswith('/supabase_') and re.fullmatch('[0-9a-f]{64}', job_id) is not None
                and container == job_id and project == env.project_id and network == env.network
                and image == env.image_ids.get('auth'))
    if len(parts) != 2:
        return False
    name, image = parts
    if name == f'/supabase_rest_{env.project_id}':
        # Check before the first process runs, including restart and unpause.
        return image == env.image_ids.get('rest') and _rest_runtime_ok(container)
    return any(name == f'/supabase_{service}_{env.project_id}' and image == env.image_ids.get(service)
               for service in CLI_CACHE)


def _guarded_cli(env, command):
    """TK-SUP-002. Only local Docker, with a private socket for the duration of this CLI command."""
    _local_docker_env()
    aliases = {env.image_registry + "/" + CLI_CACHE[name]: value for name, value in env.image_ids.items()}

    try:
        with image_guard.guard(aliases, lambda container: _verified_start(env, container),
                               host_limits=STACK_LIMITS, project_dir=env.project_dir) as guard:
            result = _run(command, registry=env.image_registry, docker_host='unix://' + guard.server_address,
                          credentials=env.credentials)
            if guard.denied:
                raise _CommandFailed(f'CLI image guard: {guard.denied}')
            return result
    except OSError as e:
        raise _CommandFailed('could not initialize the local Docker image guard') from e


# supabase start --help, pinned CLI 2.122.0. Do not let extra services in a
# project's config expand the set of images E1 has verified (TK-SUP-002).
EXCLUDED_SERVICES = ('realtime,storage-api,imgproxy,mailpit,postgres-meta,studio,'
                     'edge-runtime,logflare,vector,supavisor')


def _start(env, matrix):
    si = env.recipe['service_init']
    _create_network(env)
    _open_relays(env)
    r = _guarded_cli(env, [env.cli, 'start', '--exclude', EXCLUDED_SERVICES, '--workdir', str(env.project_dir), '--network-id', env.network])
    if r.returncode:
        raise _Stop(Blocked('service_init', 'the stack failed to start (migrations and seed are applied at start)',
                            _said(env, r.stdout + r.stderr)))
    _running_services(env, matrix, 'service_init')
    _read_status(env)
    _limit_stack(env)
    env.isolation = _check_isolation(env)
    have = set(_psql(env, 'select extname from pg_extension;').split())
    missing = [e for e in si['extensions'] if e not in have]
    if missing:
        raise _Stop(Blocked('service_init', f'required extensions missing: {missing}'))
    env.isolation['limits'] += _check_judged_relations(env, 'service_init')


# 〈定義：E1 隔離〉 判定所讀的資料庫物件: the migrations are the application's, and run as postgres, which may
# create event triggers. What the observer reads must be the stored rows themselves, read with the database's own
# functions: a view or a rule would run the application's SQL when the observer reads, an event trigger on login
# would run it when the observer logs in, and a function, operator or cast added to pg_catalog would stand in for
# the ones its digests use. The values are the recipe's table names, plain identifiers (sql_value_problem).
JUDGED_SQL = """set search_path = pg_catalog, pg_temp;
select json_build_object(
  'relations', (select json_agg(json_build_array(n.name, c.relkind,
      (select count(*) from pg_rewrite r where r.ev_class = c.oid),
      (select coalesce(json_agg(t.tgname order by t.tgname), '[]') from pg_trigger t
        where t.tgrelid = c.oid and not t.tgisinternal)) order by n.name)
    from (values {names}) as n(name) left join pg_class c on c.oid = to_regclass(n.name)),
  'event_triggers', (select coalesce(json_agg(json_build_array(e.evtname, e.evtevent, pg_get_userbyid(e.evtowner))
      order by e.evtname), '[]') from pg_event_trigger e
    where e.evtevent = 'login' or e.evtowner <> (select oid from pg_roles where rolname = 'supabase_admin')),
  'catalog', (select coalesce(json_agg(x order by x), '[]') from (
      select 'function ' || p.oid::regprocedure::text as x from pg_proc p
        where p.pronamespace = 'pg_catalog'::regnamespace and p.oid >= 16384
          and not exists (select 1 from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid
                          and d.deptype = 'e')
      union all
      select 'operator ' || o.oid::regoperator::text from pg_operator o
        where o.oprnamespace = 'pg_catalog'::regnamespace and o.oid >= 16384
          and not exists (select 1 from pg_depend d where d.classid = 'pg_operator'::regclass and d.objid = o.oid
                          and d.deptype = 'e')
      union all
      select 'cast ' || format_type(k.castsource, null) || ' as ' || format_type(k.casttarget, null) from pg_cast k
        where k.oid >= 16384 and k.castsource < 16384 and k.casttarget < 16384
          and not exists (select 1 from pg_depend d where d.classid = 'pg_cast'::regclass and d.objid = k.oid
                          and d.deptype = 'e')) as found));"""


def judged_tables(recipe):
    """The tables whose rows decide a verdict: the observer's documents table and every table the observer may
    read (recipe observer.select_on), schema-qualified."""
    named = (recipe.get('observer') or {}).get('select_on') or []
    return sorted({'public.documents'} | {t if '.' in t else f'public.{t}' for t in named})


def judged_problems(found):
    """(problems, notes) for what JUDGED_SQL found: a problem blocks the run; a note goes into the isolation
    record's limits. A trigger on a judged table is a note, not a problem: it runs on writes, whose effect the
    observer reads as it is, and an application may have one (the side-effect-on-denial sample does)."""
    problems, notes = [], []
    for name, kind, rules, triggers in found['relations']:
        if kind is None:
            problems.append(f'{name} does not exist')
        elif kind != 'r':
            problems.append(f'{name} is not a plain table (relkind {kind!r}): reading it would run the application\'s SQL')
        elif rules:
            problems.append(f'{name} has {rules} rule(s): reading or writing it would run the application\'s SQL')
        if triggers:
            notes.append(f'triggers on the judged table {name}: {", ".join(triggers)}; they run on writes, whose '
                         'effect the observer reads as stored')
    for name, event, owner in found['event_triggers']:
        problems.append(f'event trigger {name} ({event}, owned by {owner}) could run the application\'s SQL '
                        'when the toolkit or the observer acts on the database')
    problems += [f'{x} in pg_catalog is not the database\'s own' for x in found['catalog']]
    return problems, notes


def _check_judged_relations(env, step):
    """〈定義：E1 隔離〉 判定所讀的資料庫物件, after start and after each reset. Returns the notes for the isolation
    record's limits; raises _Stop when what the observer would read is not the stored rows."""
    names = ', '.join(f"('{t}')" for t in judged_tables(env.recipe))
    try:
        found = json.loads(_psql(env, JUDGED_SQL.format(names=names)).strip().splitlines()[-1])
        problems, notes = judged_problems(found)
    except (_CommandFailed, ValueError, IndexError, KeyError, TypeError):
        raise _Stop(Blocked(step, 'cannot check the database objects the observer reads')) from None
    if problems:
        raise _Stop(Blocked(step, 'what the observer would read is not only the stored rows; it was stopped',
                            '\n'.join(problems)))
    return notes


LOOPBACK_OPTION = 'com.docker.network.bridge.host_binding_ipv4'

# 〈定義：E1 隔離〉 宿主機入口: the two ports the CLI and the toolkit use, and the container port behind each.
RELAYED = (('api', 54321, 'kong', 8000), ('db', 54322, 'db', 5432))
ISOLATION_LIMITS = (
    'containers share the host kernel: container isolation is not full isolation (TK-SBX-007)',
    'no disk limit is set on the stack containers: the CLI that starts them offers none (TK-SBX-003)',
    "the observer's queries run inside the db container, which belongs to the application under test: the "
    "observer's password is handed to the process of each query there (TK-IDN-005)",
    "the stack's database keeps the pinned CLI's fixed default password, which cannot be set per run: the host "
    "entry admits only processes of the user the toolkit runs as, who can reach the stack anyway (TK-ENV-008)",
)


# 〈定義：E1 隔離〉 資源限制 (TK-SBX-003): what each stack container may use. The CLI starts the containers
# without limits, so they are set on the running containers and read back by the check after start.
STACK_LIMITS = {'cpus': 2, 'memory_mb': 2048, 'pids': 1024}


def _limit_stack(env):
    names = [f'supabase_{s}_{env.project_id}' for s in sorted(_containers(env))]
    if not names:
        return  # nothing to limit: the isolation check that follows blocks a stack without containers
    memory = f'{STACK_LIMITS["memory_mb"]}m'
    r = _run(['docker', 'update', '--cpus', str(STACK_LIMITS['cpus']), '--memory', memory, '--memory-swap', memory,
              '--pids-limit', str(STACK_LIMITS['pids']), *names], timeout=120)
    if r.returncode:
        raise _Stop(Blocked('service_init', 'the resource limits could not be set on the stack containers',
                            _tail(r.stdout + r.stderr)))


def _create_network(env):
    """A dedicated internal network (TK-SBX-004, TK-ENV-008, 〈定義：E1 隔離〉): Docker drops traffic between an
    internal network and every other network, resolves no outside name on it and publishes no port from it.

    The loopback option stays so that a port could only ever be published on 127.0.0.1.
    """
    _run(['docker', 'network', 'rm', env.network], timeout=60)
    r = _run(['docker', 'network', 'create', '--driver', 'bridge', '--ipv6=false', '--internal',
              '-o', f'{LOOPBACK_OPTION}=127.0.0.1', env.network], timeout=60)
    if r.returncode:
        raise _Stop(Blocked('service_init', f'cannot create the internal network {env.network}',
                            _tail(r.stdout + r.stderr)))


def _address(env, service):
    """The address of a stack container on the toolkit network; '' when it is not there (yet)."""
    try:
        r = _run(['docker', 'inspect', '-f', '{{json .NetworkSettings.Networks}}',
                  f'supabase_{service}_{env.project_id}'], timeout=60)
        return json.loads(r.stdout)[env.network]['IPAddress'] or ''
    except (_CommandFailed, json.JSONDecodeError, KeyError, TypeError):
        return ''


def _open_relays(env):
    """〈定義：E1 隔離〉 宿主機入口: listen on 127.0.0.1 where the CLI and the toolkit expect the API and the
    database, before the stack starts (the CLI applies migrations through the database port)."""
    _close_relays(env)
    config = _project_config(env.project_dir)
    for section, default, service, inner in RELAYED:
        port = (config.get(section) or {}).get('port', default)
        try:
            env.relays.append(forward.Relay(port, lambda service=service: _address(env, service), inner))
        except (OSError, OverflowError, TypeError) as e:
            raise _Stop(Blocked('service_init', f'cannot listen on 127.0.0.1:{port} for the {service} service: '
                                                f'{type(e).__name__}', str(e))) from e


def _close_relays(env):
    for relay in env.relays:
        relay.close()
    env.relays.clear()


def _inside(path, directory):
    return path == directory or directory in path.parents


# TK-ARC-002: the untrusted stack must have no path to control files or external networks.
def isolation_problems(network, containers, env_network, project_dir, toolkit_dir, limits=None):
    """〈定義：E1 隔離〉 啟動後檢查: what makes a started stack unfit to be tested, from `docker network inspect`
    and `docker inspect` output. An empty list means every check held.

    The network is internal (TK-SBX-004); every container is unprivileged (TK-SBX-002), attached to that network
    only, publishes no port (TK-ENV-008), and mounts nothing from the host but files of the project under test:
    not the Docker control socket (TK-SBX-001) and nothing of the control area (TK-SBX-005). Every container
    carries the CPU, memory and process limits of `limits` (STACK_LIMITS by default; TK-SBX-003)."""
    limits = STACK_LIMITS if limits is None else limits
    expected = {'NanoCpus': int(limits['cpus'] * 10**9), 'Memory': limits['memory_mb'] * 2**20,
                'PidsLimit': limits['pids']}
    problems = []
    if not isinstance(network, dict) or network.get('Internal') is not True:
        problems.append(f'network {env_network} is not internal')
    if not isinstance(containers, list) or not containers:
        return problems + ['no stack container could be inspected']
    for c in containers:
        if not isinstance(c, dict):
            problems.append('a container could not be inspected')
            continue
        name = str(c.get('Name', '?')).lstrip('/')
        host = c.get('HostConfig') if isinstance(c.get('HostConfig'), dict) else {}
        settings = c.get('NetworkSettings') if isinstance(c.get('NetworkSettings'), dict) else {}
        if host.get('Privileged') is not False:
            problems.append(f'{name}: runs privileged')
        if host.get('CapAdd'):
            problems.append(f'{name}: adds Linux capabilities {host.get("CapAdd")}')
        if host.get('Devices'):
            problems.append(f'{name}: mounts host devices {host.get("Devices")}')
        if host.get('PidMode'):
            problems.append(f'{name}: uses custom PidMode {host.get("PidMode")!r}')
        ipc_mode = host.get('IpcMode')
        if isinstance(ipc_mode, str) and (ipc_mode == 'host' or ipc_mode.startswith('container:')):
            problems.append(f'{name}: uses shared IpcMode {ipc_mode!r}')
        unlimited = sorted(k for k, v in expected.items() if host.get(k) != v)
        if unlimited:
            problems.append(f'{name}: resource limits not in force: {unlimited}')
        networks = sorted(settings.get('Networks') or {})
        if networks != [env_network]:
            problems.append(f'{name}: attached to {networks}, not to {env_network} only')
        published = [p for p, bound in (settings.get('Ports') or {}).items() if bound]
        if published:
            problems.append(f'{name}: publishes {sorted(published)}')
        mounts = c.get('Mounts')
        if not isinstance(mounts, list):
            problems.append(f'{name}: mounts could not be read')
            continue
        proj_root = Path(project_dir).resolve()
        tool_root = Path(toolkit_dir).resolve()
        for m in mounts:
            m = m if isinstance(m, dict) else {}
            source, kind = str(m.get('Source', '')), m.get('Type')
            if source.endswith('docker.sock') or str(m.get('Destination', '')).endswith('docker.sock'):
                problems.append(f'{name}: mounts the Docker control socket')
            elif kind in ('volume', 'tmpfs'):
                continue
            else:
                try:
                    path = Path(source).resolve() if source else None
                except (OSError, ValueError):
                    path = None
                if path is not None and path.name == 'docker.sock':
                    problems.append(f'{name}: mounts the Docker control socket')
                elif path is None or not _inside(path, proj_root) or _inside(path, tool_root) or _inside(tool_root, path):
                    problems.append(f'{name}: mounts {source or "an unknown source"} from the host, '
                                    'outside the project under test')
    return problems


def _check_isolation(env):
    """Check the started stack against 〈定義：E1 隔離〉 and return the isolation record of the profile."""
    services = sorted(_containers(env))
    names = [f'supabase_{s}_{env.project_id}' for s in services]
    try:
        network = json.loads(_run(['docker', 'network', 'inspect', env.network], timeout=60).stdout)[0]
        containers = json.loads(_run(['docker', 'inspect', *names], timeout=60).stdout) if names else []
    except (json.JSONDecodeError, IndexError, KeyError, TypeError):
        raise _Stop(Blocked('service_init', 'cannot inspect the stack to check its isolation'))
    problems = isolation_problems(network, containers, env.network, env.project_dir, Path(__file__).resolve().parent)
    if len(containers) != len(names):
        problems.append('not every stack container could be inspected')
    if problems:
        raise _Stop(Blocked('service_init', 'the started stack is not isolated as required; it was stopped',
                            '\n'.join(problems)))
    return {'outbound': 'blocked', 'method': 'internal-network',
            'host_access': [f'127.0.0.1:{r.port} -> {service}:{r.inner_port}'
                            for r, (_, _, service, _) in zip(env.relays, RELAYED)],
            'containers_checked': services,
            'resource_limits': dict(STACK_LIMITS),
            'limits': list(ISOLATION_LIMITS)}


def _read_status(env):
    r = _run([env.cli, 'status', '-o', 'json', '--workdir', str(env.project_dir)], timeout=120,
             credentials=env.credentials)
    try:
        status = json.loads(r.stdout[r.stdout.index('{'):])
    except ValueError:
        raise _Stop(Blocked('service_init', 'cannot read the stack status', _said(env, r.stdout + r.stderr)))
    # 〈定義：E1 隔離〉 堆疊憑證: a project's config or env file that sets them wins over this run's; never the values
    unused = [name for name, shown in CREDENTIAL_STATUS.items()
              if env.credentials and status.get(shown) != env.credentials[name]]
    if unused:
        raise _Stop(Blocked('service_init', f'the stack does not use the {" and ".join(unused)} made for this run '
                                            '(the project\'s supabase/config.toml or env file sets its own); a stack '
                                            'whose credentials others may know is not used'))
    env.api_url = status.get('API_URL', '')
    env.anon_key = status.get('ANON_KEY') or status.get('PUBLISHABLE_KEY', '')
    # Public API keys in both formats (TK-DYN-004): legacy anon JWT and sb_publishable_.
    env.api_keys = {f: k for f, k in (('anon-jwt', status.get('ANON_KEY')),
                                      ('publishable', status.get('PUBLISHABLE_KEY'))) if k}
    if not env.api_url or not env.anon_key:
        raise _Stop(Blocked('service_init', 'stack status lacks the API URL or anon key'))
    parsed = urlsplit(env.api_url)
    expected_port = env.relays[0].port if env.relays else None
    if (parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or parsed.port is None
            or (expected_port is not None and parsed.port != expected_port)):
        raise _Stop(Blocked('service_init',
                            f'stack status API_URL {env.api_url!r} does not target the local E1 relay'))


def _seeded_markers(env):
    return _psql(env, 'select title from public.documents order by title;').splitlines()  # one title a line: a title may hold spaces


def _check_test_data(env):
    td = env.recipe['test_data']
    have = set(_seeded_markers(env))
    missing = [m for m in td['markers'] if m not in have]
    if missing:
        raise _Stop(Blocked('test_data', f'seeded resources missing: {missing}; dependent cases are blocked, '
                                         'permissions are not guessed'))
    for table in td['related_resources']:
        if _psql(env, f'select count(*) from public.{table};').strip() == '0':
            raise _Stop(Blocked('test_data', f'related resource table {table!r} is empty'))


OBSERVER_ROLE = 'maz_observer'


def _create_observer(env):
    """Dedicated read-only login role for the observer (TK-IDN-012), created by the provisioning identity.

    BYPASSRLS lets it read every row of the judged tables without touching the
    application's own policies; it gets SELECT on recipe.observer.select_on only.
    """
    tables = (env.recipe.get('observer') or {}).get('select_on') or []
    if not tables:
        return
    # TK-IDN-005. psql's password prompt reads stdin and sends only a verifier.
    # The database logs role DDL, so never interpolate the password into SQL.
    password = secrets.token_urlsafe(24)
    grants = ''.join(f'grant select on {t} to {OBSERVER_ROLE};\n' for t in tables)
    schemas = sorted({t.split('.')[0] if '.' in t else 'public' for t in tables})
    usage = ''.join(f'grant usage on schema {s} to {OBSERVER_ROLE};\n' for s in schemas)
    try:
        _psql(env, f"""
do $$ begin
  if exists (select 1 from pg_roles where rolname = '{OBSERVER_ROLE}') then
    execute 'drop owned by {OBSERVER_ROLE}';
    execute 'drop role {OBSERVER_ROLE}';
  end if;
end $$;
create role {OBSERVER_ROLE} login bypassrls nosuperuser nocreatedb nocreaterole noinherit;
{usage}{grants}
\\password {OBSERVER_ROLE}
{password}
{password}
""")
    except _CommandFailed:
        raise _Stop(Blocked('auth', f'cannot create the observer role {OBSERVER_ROLE}')) from None
    env.observer = {'role': OBSERVER_ROLE, 'password': password, 'select_on': list(tables),
                    'host': _db_address(env)}


def _db_address(env):
    """The db container's address on the toolkit network.

    The image trusts connections to 127.0.0.1 inside the container without a
    password; connections to this address use scram-sha-256, so the observer
    really authenticates as its own role.
    """
    address = _address(env, 'db')
    if not address:
        raise _Stop(Blocked('auth', f'cannot find the db address on {env.network} for the observer'))
    return address


def _login(env, name, email, password):
    status, body = _http('POST', f'{env.api_url}/auth/v1/token?grant_type=password',
                         {'apikey': env.anon_key}, {'email': email, 'password': password})
    if status != 200 or not isinstance(body, dict) or 'access_token' not in body:
        raise _Stop(Blocked('auth', f'{name}: login failed (HTTP {status}); no other identity is substituted'))
    return body


def _check_auth(env):
    """Log in every identity whose login this version automates. Resetting the password of a test account is
    provisioning that identity's own credential on synthetic data; no control of the application is changed
    (〈定義：認證與登入方式〉)."""
    for ident in env.recipe['auth']['identities']:
        if ident.get('email') and not login_problem(ident):
            count = env.measure['authentication'].setdefault(ident['name'], {'attempts': 0, 'successes': 0})
            _measured(count, _open_session, env, ident['name'], ident['email'])


def _open_session(env, name, email):
    """Give the identity a new password, log it in and keep its refreshed session."""
    # Generate the ephemeral credential in the same statement, keeping it out of logged SQL.
    sql = ("with fresh as materialized (select encode(extensions.gen_random_bytes(24), 'hex') as pw) "
           "update auth.users set encrypted_password = extensions.crypt(fresh.pw, extensions.gen_salt('bf')) "
           f"from fresh where email = '{email}' returning fresh.pw;")
    try:
        updated = _psql(env, sql)
    except _CommandFailed:
        raise _Stop(Blocked('auth', f'{name}: test account provisioning failed')) from None
    lines = updated.splitlines()
    if len(lines) != 2 or lines[1] != 'UPDATE 1' or not re.fullmatch('[0-9a-f]{48}', lines[0]):
        raise _Stop(Blocked('auth', f'{name}: could not provision one seeded account for {email}'))
    password = lines[0]
    tokens = _login(env, name, email, password)
    status, refreshed = _http('POST', f'{env.api_url}/auth/v1/token?grant_type=refresh_token',
                              {'apikey': env.anon_key}, {'refresh_token': tokens['refresh_token']})
    if status != 200 or 'access_token' not in (refreshed or {}):
        raise _Stop(Blocked('auth', f'{name}: token refresh failed (HTTP {status})'))
    env.tokens[name] = {'access_token': refreshed['access_token'], 'refresh_token': refreshed['refresh_token']}
    env.session_lifetimes[name] = refreshed.get('expires_in')  # TK-SEC-009: seconds; not a credential, so kept apart


def relogin(env, name):
    """〈定義：故障注入〉 影響限於該案例: give an identity whose session a fault ended a new one. Returns Blocked when
    it cannot; the identity then has no session at all, so a later case that needs it is blocked at its identity
    check instead of running with a session nobody can vouch for."""
    identity = next((i for i in env.recipe['auth']['identities'] if i['name'] == name), {})
    email = identity.get('email')
    env.tokens.pop(name, None)
    if not email or login_problem(identity):
        return None  # an anonymous identity, or one the toolkit does not log in, has no session to give back
    count = env.measure['authentication'].setdefault(name, {'attempts': 0, 'successes': 0})
    try:
        _measured(count, _step, 'auth', _open_session, env, name, email)
    except _Stop as stop:
        return stop.blocked
    return None


def _headers(env, identity):
    h = {'apikey': env.anon_key}
    if identity in env.tokens:
        h['Authorization'] = 'Bearer ' + env.tokens[identity]['access_token']
    return h


def _check_health(env):
    up = {}
    for service in env.recipe['health']['services_up']:
        path = {'rest': '/rest/v1/', 'auth': '/auth/v1/health'}.get(service)
        if not path:
            raise _Stop(Blocked('health', f'no health check known for service {service!r}'))
        up[service], _ = _http('GET', env.api_url + path, {'apikey': env.anon_key})
    down = {s: c for s, c in up.items() if c != 200}
    if down:
        raise _Stop(Blocked('health', f'services not available: {down}'))
    results = []
    for op in env.recipe['health']['legit_operations']:
        table = str(op.get('read', ''))
        if not re.fullmatch(r'[a-z_][a-z0-9_]*', table):
            raise _Stop(Blocked('health', f'invalid health check table name {table!r}'))
        status, rows = _http('GET', f"{env.api_url}/rest/v1/{table}?select=title&title=eq.{quote(str(op['marker']), safe='')}",
                             _headers(env, op['identity']))
        ok = status == 200 and rows == [{'title': op['marker']}]
        results.append({'identity': op['identity'], 'read': op['read'], 'marker': op['marker'], 'ok': ok})
        if not ok:
            raise _Stop(Blocked('health', f"legit operation failed: {op['identity']} cannot read {op['marker']} "
                                          f"(HTTP {status}); a reachable API is not enough to pass"))
    return {'services_up': up, 'legit_operations': results}


# --- EnvironmentProfile -----------------------------------------------------------

def _containers(env):
    r = _run(['docker', 'ps', '--format', '{{.Names}}\t{{.Image}}\t{{.Ports}}'], timeout=60)
    if r.returncode:
        raise _CommandFailed('docker ps could not list the stack containers')
    suffix = '_' + env.project_id
    out = {}
    for line in r.stdout.splitlines():
        name, image, ports = (line.split('\t') + ['', ''])[:3]
        if name.startswith('supabase_') and name.endswith(suffix):
            out[name[len('supabase_'):-len(suffix)]] = {'image': image, 'ports': ports}
    return out


# Local lookup keys of the pinned CLI. They are never used to pull an image.
CLI_CACHE = {'auth': 'supabase/gotrue:v2.197.0', 'db': 'supabase/postgres:17.11.0.006',
             'rest': 'supabase/postgrest:v16.5', 'kong': 'supabase/kong:2.8.1'}


def _check_service_versions(env, services, step):
    """Match the CLI's local plan before pulling anything. 2.122.0 omits Kong and
    names PostgREST by its upstream repository. Remote versions are irrelevant.
    """
    for name, key in CLI_CACHE.items():
        pin = services[name]
        if (pin.get('cli_cache') != key or pin['image'].split('/')[-1].split(':')[0] != key.split('/')[-1].split(':')[0]):
            raise _Stop(Blocked(step, f'invalid CLI cache mapping for {key}'))
    result = _run([env.cli, 'services', '--workdir', str(env.project_dir), '-o', 'json'], timeout=60,
                  credentials=env.credentials)
    try:
        rows = json.loads(result.stdout)
    except (ValueError, RecursionError):
        rows = None
    if (result.returncode or not isinstance(rows, list)
            or not all(isinstance(row, dict) and isinstance(row.get('name'), str) for row in rows)):
        raise _Stop(Blocked(step, 'cannot verify local service versions from the Supabase CLI'))
    for service, repo in [('db', 'supabase/postgres'), ('auth', 'supabase/gotrue'), ('rest', 'postgrest/postgrest')]:
        versions = [row.get('local') for row in rows if row['name'] == repo]
        if versions != [services[service]['cli_cache'].rsplit(':', 1)[1]]:
            raise _Stop(Blocked(step, f'local version of {repo} does not match the support matrix'))


def _service_images(env, matrix, step):
    """TK-SUP-002: populate the pinned CLI's tag cache and verify it before start or reset.
    Never run an image to inspect it. A cached tag with a changed digest blocks the run.
    """
    services = matrix.get('services')
    requested = env.recipe['service_init']['services']
    if (not isinstance(services, dict) or not isinstance(requested, list)
            or not all(isinstance(s, str) for s in requested)
            or len(requested) != len(services) or set(requested) != set(services) or set(services) != {'auth', 'db', 'kong', 'rest'}):
        raise _Stop(Blocked(step, 'E1 needs the four pinned services in the recipe and support matrix'))
    for name, pin in sorted(services.items()):
        image = pin.get('image') if isinstance(pin, dict) else None
        digest = pin.get('digest') if isinstance(pin, dict) else None
        if (not isinstance(image, str) or not re.fullmatch(r'[a-z0-9][a-z0-9./_-]+:[\w.-]+', image)
                or not isinstance(digest, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest)):
            raise _Stop(Blocked(step, f'invalid service image pin for {name}'))
    _check_service_versions(env, services, step)
    # Rootless engines without delegated controllers can accept limits without enforcing them.
    limits = _run(['docker', 'info', '--format', sandbox.CONTROLLER_FORMAT], timeout=60)
    if not sandbox.controllers_available(limits.returncode, limits.stdout):
        raise _Stop(Blocked(step, 'Docker cannot confirm memory, CPU and PID limits for E1'))
    try:
        verified = _verified_images(matrix)
    except _CommandFailed as error:
        raise _Stop(Blocked(step, 'cannot verify service images (postgres, gotrue, postgrest, kong)', str(error))) from error
    # Bind all derived runtimes to their upstream images before assigning CLI tags.
    for name in ('auth', 'db', 'kong', 'rest'):
        try:
            verified[name] = kong_image.prepare(_run, verified[name], services[name]['compatibility'], name)
        except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError,
                EOFError, subprocess.SubprocessError) as error:
            reason = str(error) if str(error) in (
                'invalid image digest', 'unrecognized base or layer', 'unexpected base image',
                'unsupported service image', 'invalid layer count', 'invalid layer', 'invalid Docker metadata',
                'cannot save base', 'runtime digest mismatch', 'cannot load runtime', 'cannot verify runtime',
                'distribution package checksum mismatch', 'security layer digest mismatch') else type(error).__name__
            raise _Stop(Blocked(step, f'cannot verify {name} security update', reason)) from error
    env.image_sources = {name: (pin['image'], pin['digest']) for name, pin in services.items()}
    env.image_registry = _stage_images(services, verified, step)
    return verified


def _stage_images(services, verified, step):
    """Give the pinned CLI only a local cache (TK-SUP-002).
    Supabase CLI v2.122.0, apps/cli-go/internal/utils/docker.go: GetRegistryImageUrls
    uses only the override and DockerResolveImageIfNotCached inspects it before any pull.
    The reserved .invalid domain (RFC 2606) has no public registry to fall back to.
    Cache tags, like the source images, persist across runs on the dedicated host.
    """
    key = json.dumps(verified, sort_keys=True).encode()
    registry = 'maz-e1-' + hashlib.sha256(key).hexdigest()[:32] + '.invalid'
    for name, image_id in verified.items():
        alias = registry + '/' + services[name]['cli_cache']
        listed = _run(['docker', 'image', 'ls', '--quiet', '--no-trunc', alias], timeout=60)
        if listed.returncode:
            raise _Stop(Blocked(step, f'cannot check local cache for {name}'))
        if not listed.stdout.strip():
            if _run(['docker', 'image', 'tag', image_id, alias], timeout=60).returncode:
                raise _Stop(Blocked(step, f'cannot cache verified image for {name}'))
        actual = _run(['docker', 'image', 'inspect', '--format', '{{.Id}}', alias], timeout=60)
        if actual.returncode or actual.stdout.strip() != image_id:
            raise _Stop(Blocked(step, f'local cache differs from verified image for {name}'))
    return registry


# TK-SBX-003. Only emit fixed markers. Container environment values can carry database credentials.
_REST_RUNTIME_CHECK = (
    '{{range .Config.Env}}{{if eq . "' + kong_image.REST_LOCALE + '"}}L'
    '{{else if eq . "' + kong_image.REST_HEAP + '"}}H'
    '{{else}}{{$key := index (split . "=") 0}}'
    '{{if or (eq $key "LC_ALL") (eq $key "LOCPATH") (eq $key "GCONV_PATH") (eq $key "GHCRTS")'
    ' (eq $key "OPENSSL_CONF") (eq $key "OPENSSL_CONF_INCLUDE") (eq $key "OPENSSL_MODULES")'
    ' (eq $key "OPENSSL_ENGINES") (eq $key "SSL_CERT_DIR") (eq $key "SSL_CERT_FILE")'
    ' (eq $key "PGSSLROOTCERT") (eq $key "PGSSLMODE")}}X{{end}}'
    '{{end}}{{end}}'
    '{{if ne .Path "/bin/postgrest"}}X{{end}}'
    # GHC accepts command line RTS options even when GHCRTS is fixed.
    '{{range .Args}}{{if eq . "+RTS"}}X{{end}}{{end}}'
)


def _rest_runtime_ok(container):
    """TK-SBX-003. Enforce the same configuration at startup and during readiness."""
    try:
        runtime = _run(['docker', 'container', 'inspect', '--format', _REST_RUNTIME_CHECK, container], timeout=60)
    except _CommandFailed:
        return False
    return runtime.returncode == 0 and runtime.stdout.strip() in ('LH', 'HL')


def _running_services(env, matrix, step):
    """Check the immutable ID of each container, not what its tag currently resolves to."""
    running = _containers(env)
    if set(running) != set(env.image_ids) or not running:
        raise _Stop(Blocked(step, 'running service set differs from verified images'))
    services = {}
    for name, item in running.items():
        container = f'supabase_{name}_{env.project_id}'
        actual = _run(['docker', 'container', 'inspect', '--format', '{{.Image}}', container], timeout=60)
        pin = matrix['services'][name]
        alias = env.image_registry + '/' + CLI_CACHE[name]
        # docker ps may abbreviate an ID passed at create time. The full inspect ID is mandatory.
        runtime = env.image_ids[name]
        if (actual.returncode or actual.stdout.strip() != runtime
                or item['image'] not in (alias, runtime, runtime.removeprefix('sha256:')[:12])
                or pin.get('cli_cache') != CLI_CACHE[name]
                or env.image_sources.get(name) != (pin.get('image'), pin.get('digest'))):
            raise _Stop(Blocked(step, f'{name} is not running the verified service image'))
        if name == 'rest' and not _rest_runtime_ok(container):
            raise _Stop(Blocked(step, 'cannot verify PostgREST locale, TLS environment and heap limit'))
        if name in ('auth', 'db', 'kong', 'rest'):
            if actual.stdout.strip() != pin['compatibility']['runtime_id']:
                raise _Stop(Blocked(step, f'{name} runtime differs from the support matrix'))
            services[name] = {**item, 'image': alias, 'image_digest': actual.stdout.strip(), 'origin': pin['image'],
                              'origin_digest': pin['digest'], 'update_digest': pin['compatibility']['update']}
            if 'layer' in pin['compatibility']:
                services[name]['layer_digest'] = pin['compatibility']['layer']
        else:
            services[name] = {**item, 'image': pin['image'], 'image_digest': pin['digest']}
    return services


def service_in_matrix(pinned, image, digest):
    """TK-SCP-001. Match the full registry, repository, tag and content digest."""
    return bool(image and digest and pinned and image == pinned.get('image') and digest == pinned.get('digest'))


def _profile(env, tools, matrix, health):
    services = _running_services(env, matrix, 'health')
    cli_entry = matrix['tools']['supabase-cli']
    version = _run([tools['supabase-cli'], '--version'], timeout=60).stdout.strip()
    engine = _run(['docker', 'version', '--format', '{{.Server.Version}}'], timeout=60).stdout.strip()
    config = _project_config(env.project_dir)
    disabled = sorted(k for k, v in config.items() if isinstance(v, dict) and v.get('enabled') is False)
    identities = {}
    for ident in env.recipe['auth']['identities']:
        name = ident['name']
        if login_problem(ident):  # TK-ENV-005: blocked, with its reason; no path is claimed for it
            identities[name] = {'path': f'not logged in: login {ident["login"]!r} is not automated', 'login': 'blocked',
                                'account': ident['email'], 'reason': login_problem(ident)}
            continue
        identities[name] = ({'path': ANON_PATH, 'login': 'none'} if 'email' not in ident
                            else {'path': USER_PATH, 'login': 'ok', 'account': ident['email'],
                                  # TK-SEC-009: the test credential is short-lived; it lives in memory only
                                  'session_expires_in_seconds': env.session_lifetimes.get(name)})
    unsupported = []
    if version != cli_entry['version']:
        unsupported.append(f'supabase-cli {version} (matrix {cli_entry["version"]})')
    engine_entry = matrix['tools'].get('docker-engine', {})
    if engine != engine_entry.get('version'):
        unsupported.append(f'docker-engine {engine} (matrix {engine_entry.get("version")})')
    return {
        'profile_version': '1',
        'mode': MODE,
        'sample': env.recipe.get('sample', ''),
        'source_digest': env.recipe['source_build']['source_digest'],
        'seed_version': env.recipe['snapshot_reset']['seed_version'],
        'tools': {'supabase-cli': {'version': version, 'binary_sha256': cli_entry['binary_sha256']},
                  'docker-engine': {'version': engine}},
        'services': services,
        'identities': identities,
        'health': health,
        'observer': ({'role': env.observer['role'], 'select_on': env.observer['select_on'], 'bypassrls': True}
                     if env.observer else None),
        'isolation': env.isolation,
        'build_sandbox': env.build,  # 〈定義：建置沙盒〉; None: the recipe has no build command
        # TK-SBX-011, TK-SBX-012: who says the data is synthetic, and the accounts a person let out of the
        # reserved domains.
        'test_data': {'synthetic_statement': {f: env.recipe['test_data']['synthetic_statement'][f] for f in STATEMENT_FIELDS},
                      'domain_exceptions': [{f: e[f] for f in EXCEPTION_FIELDS}
                                            for e in env.recipe['test_data'].get('domain_exceptions', [])]},
        # 測試資料對照表 (#192): what a rule makes candidate test declarations from; None when the recipe has none
        'declaration_map': declaration_map.of(env.recipe),
        'unsupported': unsupported,
        'deployment': {'environment_variables': list(env.recipe['deployment']['environment_variables']),
                       'test_substitutes': [{f: s[f] for f in SUBSTITUTE_FIELDS}
                                            for s in env.recipe['deployment']['test_substitutes']]},
        # 〈定義：必要輸入〉 部署資訊: what the E1 stack does not give the application, as the recipe declares it
        'known_differences': [f'service disabled in this stack: {d}' for d in disabled] + deployment_differences(env.recipe) + [
            UNVERIFIED_AUTHENTICATION,
            *[f"{name} security layer {item['update_digest']} applied to {item['origin']}@{item['origin_digest']}"
              for name, item in services.items() if 'update_digest' in item],
            *([f"Kong runtime derived from {services['kong']['origin']}@{services['kong']['origin_digest']} "
               f"with compatibility layer {services['kong']['layer_digest']}; the CLI tag is a lookup key"]
              if 'origin' in services.get('kong', {}) else []),
            'E1 local stack: no cloud network, real third-party identity or hosted-only limits; '
            'results here do not imply E2 or production (TK-ENV-007)',
        ],
    }


# --- interface ------------------------------------------------------------------

def prepare(project_dir, matrix=None):
    """Prepare an E1 stack for the project's BuildRecipe. Returns Ready or Blocked."""
    project_dir = Path(project_dir).resolve()
    recipe, blocked = load_recipe(project_dir)
    if blocked:
        return blocked
    matrix = load_matrix(matrix)
    env, measure = None, new_measure(recipe)
    taken = _take_host()  # before the build sandbox, the first thing a second run would remove
    if taken:
        return Blocked('source_build', taken + '; nothing was started, stopped or removed', None, measure)
    try:
        tools, build = _measured(measure['build'], _source_build, project_dir, recipe, matrix)

        measure['initialization']['attempts'] += 1
        _check_migrations(project_dir, recipe)
        pending = Environment(project_dir, _project_id(project_dir), recipe, tools['supabase-cli'],
                              measure=measure, build=build, holds_host=True, credentials=new_credentials())
        # A rejected image must not trigger 'supabase stop' against an existing project.
        pending.image_ids = _step('service_init', _service_images, pending, matrix, 'service_init')
        env = pending
        _step('service_init', _start, env, matrix)
        measure['initialization']['successes'] += 1
        _measured(measure['test_data'], _step, 'test_data', _check_test_data, env)
        _step('auth', _create_observer, env)
        _step('auth', _check_auth, env)
        health = _measured(measure['health'], _step, 'health', _check_health, env)
        return Ready(_step('health', _profile, env, tools, matrix, health), env)
    except _Stop as stop:
        _abandon(env)
        return Blocked(stop.blocked.step, stop.blocked.reason, stop.blocked.detail, copy.deepcopy(measure))
    except BaseException:  # an interrupt (Ctrl-C) too: a started stack is never left running (TK-ENV-003)
        _abandon(env)
        raise


def _abandon(env):
    """A preparation that does not end Ready: stop what was started, then let go of the host's E1 lock."""
    try:
        if env is not None:
            _stop_quietly(env)
    finally:
        if env is None:
            _give_host()
        else:
            _give_back(env)


def reset(env, matrix=None):
    """Re-apply migrations and seed, verify the result and log the identities in again.

    Returns a fresh Ready (the reset invalidates every session). If anything
    fails, the environment is isolated (stopped) and must not be reused.
    """
    if env.recipe['snapshot_reset'].get('reset_scope') == 'none':
        return Blocked('snapshot_reset', 'the BuildRecipe declares no reset (reset_scope "none"); nothing was touched')
    if not env.usable:
        return Blocked('snapshot_reset', 'environment was isolated earlier and must not be reused')
    matrix = load_matrix(matrix)
    try:
        return _measured(env.measure['recovery'], _step, 'snapshot_reset', _reset, env, matrix)
    except _Stop as stop:  # TK-SBX-010: whatever failed, the environment is isolated and not reused
        _stop_quietly(env)
        return Blocked('snapshot_reset', stop.blocked.reason, stop.blocked.detail, copy.deepcopy(env.measure))
    except BaseException:
        _stop_quietly(env)
        raise


# TK-SBX-009: only the E1 state identified by the reset recipe is restored.
def _reset(env, matrix):
    env.image_ids = _service_images(env, matrix, 'snapshot_reset')
    _running_services(env, matrix, 'snapshot_reset')
    r = _guarded_cli(env, [env.cli, 'db', 'reset', '--workdir', str(env.project_dir), '--network-id', env.network])
    if r.returncode:
        raise _Stop(Blocked('snapshot_reset', 'reset failed; environment isolated, later cases stop',
                            _said(env, r.stdout + r.stderr)))
    _running_services(env, matrix, 'snapshot_reset')
    expected = sorted(env.recipe['test_data']['markers'])
    found = _seeded_markers(env)
    if found != expected:
        raise _Stop(Blocked('snapshot_reset', f'reset check failed: found {found}, expected {expected}; '
                                              'environment isolated'))
    _limit_stack(env)  # a container the reset made anew has no limit yet
    env.isolation = _check_isolation(env)  # the reset restarts containers: what was checked is checked again
    env.isolation['limits'] += _check_judged_relations(env, 'snapshot_reset')  # the reset re-ran the migrations
    env.tokens.clear()
    _create_observer(env)
    _check_auth(env)
    health = _measured(env.measure['health'], _check_health, env)
    return Ready(_profile(env, {'supabase-cli': env.cli}, matrix, health), env)


def _stop_stack(env):
    """Stop the stack, remove its network and close the relays. Returns what the commands said went wrong, as
    text; whether anything is left is for _leftovers() to say."""
    env.usable = False
    said = []
    try:
        for cmd, timeout in (([env.cli, 'stop', '--no-backup', '--workdir', str(env.project_dir)], 300),
                             (['docker', 'network', 'rm', env.network], 60)):
            try:
                r = _run(cmd, timeout=timeout, credentials=env.credentials if cmd[0] == env.cli else None)
                if r.returncode:
                    said.append(f'{Path(cmd[0]).name} {cmd[1]}: exit {r.returncode}: {_said(env, r.stdout + r.stderr, 5)}')
            except _CommandFailed as e:
                said.append(str(e))
    finally:
        _close_relays(env)
    return said


def _stop_quietly(env):
    """Stop the stack on a failure path. The environment is marked unusable first, and a stop command that
    does not complete does not replace the failure being handled."""
    env.usable = False
    with _stopping_stack():
        _stop_stack(env)


def _leftovers(env):
    """〈定義：中止與清理〉 銷毀的查證: the containers, volumes and network of this stack that Docker still lists.
    What cannot be listed is reported as not checked: a stack that cannot be seen is not known to be gone."""
    suffix, found = '_' + env.project_id, []
    for kind, args, mine in (
            ('container', ['ps', '-a', '--format', '{{.Names}}'],
             lambda n: (n.startswith('supabase_') and n.endswith(suffix)) or n == 'maz_build' + suffix),
            ('volume', ['volume', 'ls', '--format', '{{.Name}}'], lambda n: n.startswith('supabase_') and n.endswith(suffix)),
            ('network', ['network', 'ls', '--format', '{{.Name}}'], lambda n: n == env.network)):
        try:
            r = _run(['docker', *args], timeout=60)
        except _CommandFailed as e:
            found.append(f'{kind}s not checked: {e}')
            continue
        if r.returncode:
            found.append(f'{kind}s not checked: docker exit {r.returncode}')
            continue
        found += [f'{kind} {n}' for n in sorted(r.stdout.split()) if mine(n)]
    return found


def destroy(env):
    """Stop the stack, remove its containers, volumes and network, and check that they are gone (TK-ENV-003,
    〈定義：中止與清理〉). Returns what is left, as text: an empty list means the environment no longer exists.
    Whatever is left, the environment is never used again (TK-SBX-010). The host's E1 lock is let go of
    afterwards (#117), whatever the check found."""
    try:
        with _stopping_stack():
            said = _stop_stack(env)
            left = _leftovers(env)
    finally:
        _give_back(env)
    return left + [f'while stopping: {x}' for x in said] if left else []


def clear(project_dir, matrix=None):
    """〈定義：續跑〉 續跑前的確認: remove the stack, volumes, network and build sandbox an earlier run left for
    this project, and check that they are gone. Returns 'absent' when nothing was there and 'removed' when it
    was removed; raises RuntimeError when Docker could not be asked or something is still there, and when
    another run holds the host's E1 lock (#117): then nothing is removed."""
    project_dir = Path(project_dir).resolve()
    try:
        project_id = _project_id(project_dir)
    except _Stop as stop:
        raise RuntimeError(f'the project id cannot be read: {stop.blocked.reason}') from stop
    except (OSError, KeyError, tomllib.TOMLDecodeError) as e:
        raise RuntimeError(f'the project id cannot be read: {type(e).__name__}') from e
    taken = _take_host()
    if taken:
        raise RuntimeError(taken + '; nothing was removed')
    try:
        with _stopping_stack():
            return _clear(project_dir, project_id, matrix)
    finally:
        _give_host()


def _clear(project_dir, project_id, matrix):
    env = Environment(project_dir, project_id, {}, cli='')
    found = _leftovers(env)
    if not found:
        return 'absent'
    if any(' not checked: ' in x for x in found):
        raise RuntimeError('; '.join(found))
    try:
        env.cli = _trusted_tool('supabase-cli', load_matrix(matrix))
        _run(['docker', 'rm', '-f', f'maz_build_{project_id}'], timeout=60)
    except _Stop as stop:
        raise RuntimeError(stop.blocked.reason) from stop
    except _CommandFailed as e:
        raise RuntimeError(str(e)) from e
    left = destroy(env)
    if left:
        raise RuntimeError('; '.join(left))
    return 'removed'
