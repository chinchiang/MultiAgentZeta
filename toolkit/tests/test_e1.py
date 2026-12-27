"""E1 environment module, tested through its interface: prepare / reset / destroy.

Fast tests need no Docker. Environment tests (class names ending in Env) start a
real local Supabase stack and are skipped unless MAZ_ENV_TESTS=1.

  python3 -m unittest discover -s toolkit/tests -t .
"""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from toolkit import e1

REPO = Path(__file__).resolve().parents[2]
SAMPLES = REPO / 'samples' / 'object-authz'
# TK-VAL-001: every version of the sample. leaky-denial and side-effect-on-denial each break one check of a denial
# case and nothing else; owner-only-policies lets a former member owner reach their own rows (#234).
SAMPLE_VERSIONS = ('vulnerable', 'patched', 'legit', 'lax-update-policy', 'leaky-denial', 'side-effect-on-denial',
                   'owner-only-policies')
ENV_TESTS = os.environ.get('MAZ_ENV_TESTS') == '1'
needs_env = unittest.skipUnless(ENV_TESTS, 'environment test: set MAZ_ENV_TESTS=1 (starts a real Supabase stack)')



def setUpModule():
    # A fast test takes the host's E1 lock (#117) in a directory of its own, so that it never meets a stack that
    # environment tests may be running on this machine. Environment tests keep the real one.
    if not ENV_TESTS:
        from unittest import mock
        directory = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(e1, 'LOCK_PATH', Path(directory.name) / 'maz-e1.lock')
        patcher.start()
        unittest.addModuleCleanup(directory.cleanup)
        unittest.addModuleCleanup(patcher.stop)


def judged_reply(sql):
    """What e1.JUDGED_SQL prints on a stack whose judged tables are plain tables with no rule or trigger, with no
    event trigger of the application's and nothing added to pg_catalog (〈定義：E1 隔離〉 判定所讀的資料庫物件)."""
    import re
    names = re.findall(r"\('([A-Za-z0-9_.]+)'\)", sql)
    return 'SET\n' + json.dumps({'relations': [[n, 'r', 0, []] for n in names], 'event_triggers': [], 'catalog': []}) + '\n'


def answering_judged(psql):
    """A fake e1._psql that answers e1.JUDGED_SQL as judged_reply does and passes every other statement to psql."""
    return lambda env, sql: judged_reply(sql) if 'pg_event_trigger' in sql else psql(env, sql)


def as_the_cli_says(out, env):
    """The stdout of `supabase status -o json` as CLI 2.122.0 writes it: it shows the JWT secret and secret key
    it was given in its environment (e1.CREDENTIAL_ENV), as JWT_SECRET and SECRET_KEY."""
    try:
        status = json.loads(out[out.index('{'):])
    except ValueError:
        return out
    for name, variable in e1.CREDENTIAL_ENV.items():
        if variable in (env or {}):
            status.setdefault(e1.CREDENTIAL_STATUS[name], env[variable])
    return json.dumps(status)


# 〈TK-IDN-001〉 說明: v0.1 identities for object-level authorization.
V01_IDENTITIES = {'anonymous', 'owner', 'same_tenant_non_owner', 'other_tenant_user', 'former_member_owner',
                  'multi_tenant_owner'}


def published_bindings(project_id):
    """(host IP, host port) of every published port of the project's containers, read from Docker."""
    import subprocess
    names = subprocess.run(['docker', 'ps', '--format', '{{.Names}}'], capture_output=True, text=True).stdout.split()
    out = []
    for name in (n for n in names if n.endswith('_' + project_id)):
        inspect = subprocess.run(['docker', 'inspect', '--format', '{{json .NetworkSettings.Ports}}', name],
                                 capture_output=True, text=True).stdout
        for bindings in (json.loads(inspect) or {}).values():
            out += [(b['HostIp'], b['HostPort']) for b in bindings or []]
    return out


# 〈定義：建置配方最低內容〉 (spec.md): the six steps, and for each the settings
# named in the table's 「必要設定與驗證」 column.
STEPS = {
    'source_build': ['source_digest',     # 固定提交
                     'lockfiles',         # 依賴鎖定
                     'tools',             # 可信工具來源
                     'build_commands',    # 建置命令
                     'resources',         # 所需資源
                     'download_policy'],  # 下載政策
    'service_init': ['services',          # 啟動順序、版本、相依服務
                     'migrations',        # 資料庫遷移
                     'extensions'],       # 必要擴充
    'test_data': ['seed',                 # 初始狀態
                  'tenants', 'accounts', 'roles', 'sharing_exceptions',
                  'related_resources', 'markers',
                  'synthetic_statement'],  # 合成資料來源聲明 (TK-SBX-011)
    'auth': ['identities',                # 專用測試身分
             'token_transport',           # Cookie／標頭傳遞
             'token_refresh',             # 權杖取得與更新
             'expiry_revocation_check'],  # 過期與撤銷檢查
    'health': ['services_up',             # 應用、資料庫及背景服務可用
               'legit_operations'],       # 合法業務操作可完成
    'snapshot_reset': ['seed_version',    # 遷移與種子版本
                       'reset_scope',     # 可復原範圍
                       'reset_check',     # 重置後驗證
                       'cleanup'],        # 清理與銷毀
}


def write_recipe(d, recipe):
    (Path(d) / e1.RECIPE_FILE).write_text(json.dumps(recipe), encoding='utf-8')


def full_recipe():
    recipe = {step: {field: 'x' for field in fields} for step, fields in STEPS.items()}
    recipe['test_data']['related_resources'] = []  # the values that reach database commands have a shape
    recipe['auth']['identities'] = []
    recipe['test_data'].update(accounts=[], seed='supabase/seed.sql', synthetic_statement=dict(STATEMENT))
    recipe['deployment'] = {'environment_variables': [], 'test_substitutes': []}  # 部署資訊: none needed
    return recipe


# TK-SBX-011: a complete statement that the test data is synthetic, as a person confirming a recipe writes it.
STATEMENT = {'method': 'written by hand for the test', 'confirmed_by': 'recipe-author', 'confirmed_at': '2026-11-04T00:00:00Z'}


class RecipeRequired(unittest.TestCase):
    def test_project_without_recipe_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            result = e1.prepare(Path(d))
        self.assertIsInstance(result, e1.Blocked)
        self.assertEqual(result.step, 'recipe')
        self.assertIn('BuildRecipe', result.reason)

    def test_recipe_missing_a_step_is_blocked_before_start(self):
        for step in STEPS:
            with self.subTest(step=step), tempfile.TemporaryDirectory() as d:
                recipe = full_recipe()
                del recipe[step]
                write_recipe(d, recipe)
                result = e1.prepare(Path(d))
                self.assertIsInstance(result, e1.Blocked)
                self.assertEqual(result.step, 'recipe')
                self.assertIn(step, result.reason)

    def test_complete_recipe_passes_the_recipe_check(self):
        with tempfile.TemporaryDirectory() as d:
            write_recipe(d, full_recipe())
            result = e1.prepare(Path(d))
        self.assertNotEqual(getattr(result, 'step', None), 'recipe', result)

    def test_step_missing_a_required_setting_is_blocked_before_start(self):
        for step, field in ((s, f) for s, fs in STEPS.items() for f in fs):
            with self.subTest(setting=f'{step}.{field}'), tempfile.TemporaryDirectory() as d:
                recipe = copy.deepcopy(full_recipe())
                del recipe[step][field]
                write_recipe(d, recipe)
                result = e1.prepare(Path(d))
                self.assertIsInstance(result, e1.Blocked)
                self.assertEqual(result.step, 'recipe')
                self.assertIn(f'{step}.{field}', result.reason)

    def test_unreadable_recipe_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / e1.RECIPE_FILE).write_text('{', encoding='utf-8')
            result = e1.prepare(Path(d))
        self.assertEqual((type(result), result.step), (e1.Blocked, 'recipe'))

    def test_a_recipe_that_is_there_but_cannot_be_reached_is_unreadable_not_missing(self):
        # 〈定義：建置配方最低內容〉 讀取配方, 〈定義：JSON 檔的巢狀上限〉: there but cannot be opened is unreadable;
        # Path.is_file() said False for a recipe in a project directory that cannot be searched ("no BuildRecipe")
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        with tempfile.TemporaryDirectory() as d:
            write_recipe(d, full_recipe())
            os.chmod(d, 0o600)  # readable, not searchable
            try:
                result = e1.prepare(Path(d))
            finally:
                os.chmod(d, 0o700)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'recipe'))
        self.assertIn('BuildRecipe cannot be read', result.reason)


class SourcePinned(unittest.TestCase):
    """來源與建置：固定提交. A changed project must not be built as if it were the confirmed one."""

    def project(self, d):
        (Path(d) / 'supabase').mkdir()
        (Path(d) / 'supabase' / 'seed.sql').write_text('-- seed\n', encoding='utf-8')
        recipe = full_recipe()
        recipe['source_build']['source_digest'] = e1.source_digest(Path(d))
        write_recipe(d, recipe)

    def assert_digest_blocked(self, result, expected):
        blocked = isinstance(result, e1.Blocked) and result.step == 'source_build' and 'source_digest' in result.reason
        self.assertEqual(blocked, expected, result)

    def test_unchanged_project_passes_the_digest_check(self):
        with tempfile.TemporaryDirectory() as d:
            self.project(d)
            self.assert_digest_blocked(e1.prepare(Path(d)), False)

    def test_modified_file_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            self.project(d)
            (Path(d) / 'supabase' / 'seed.sql').write_text('-- changed\n', encoding='utf-8')
            self.assert_digest_blocked(e1.prepare(Path(d)), True)

    def test_added_file_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            self.project(d)
            (Path(d) / 'supabase' / 'extra.sql').write_text('select 1;\n', encoding='utf-8')
            self.assert_digest_blocked(e1.prepare(Path(d)), True)

    def test_tool_state_directories_are_not_part_of_the_source(self):
        # The Supabase CLI writes supabase/.temp and supabase/.branches while running.
        with tempfile.TemporaryDirectory() as d:
            self.project(d)
            (Path(d) / 'supabase' / '.temp').mkdir()
            (Path(d) / 'supabase' / '.temp' / 'cli-latest').write_text('v', encoding='utf-8')
            self.assert_digest_blocked(e1.prepare(Path(d)), False)


def _setup_diagnostic(blocked):
    # No free-form Docker output, paths, URLs, environment variables or credentials in annotations.
    stage = blocked.step if blocked.step in e1.RECIPE_STEPS else 'setup'
    component = next((s for s in ('postgres', 'postgrest', 'gotrue', 'kong')
                      if s in blocked.reason.lower()), 'stack')
    for name in ('auth', 'db', 'kong', 'rest'):
        if blocked.reason == f'cannot verify {name} security update' and blocked.detail in (
                'invalid image digest', 'unrecognized base or layer', 'unexpected base image',
                'unsupported service image', 'invalid layer count', 'invalid layer', 'invalid Docker metadata',
                'cannot save base', 'runtime digest mismatch', 'cannot load runtime', 'cannot verify runtime',
                'distribution package checksum mismatch', 'security layer digest mismatch', 'CalledProcessError',
                'HTTPError', 'KeyError', 'ValueError', 'OSError', 'ReadError'):
            return f'{stage} / {name} / {blocked.detail}'
    if 'failed to start' in blocked.reason:
        markers = ('supabase_kong_', 'supabase_auth_', 'supabase_db_', 'supabase_rest_', 'unhealthy',
                   'permission denied', 'failed to copy', 'failed to pull', 'manifest unknown',
                   'starting database', 'starting containers', 'waiting for health checks', 'timed out')
        matches = [m for m in markers if m in blocked.detail.lower()]
        if matches:
            return f'{stage} / stack / failed to start / ' + ', '.join(matches)
    for label in ('cannot verify local service versions', 'cannot confirm memory',
                  'cannot pull service image', 'cannot inspect service image', 'does not match the pinned',
                  'cannot cache verified image', 'cache differs', 'kong security update', 'failed to start', 'not running the verified',
                  'running service set differs', 'resource limits', 'isolation', 'legit operation failed'):
        if label in blocked.reason:
            return f'{stage} / {component} / {label}'
    return f'{stage} / {component} / preparation blocked'


@needs_env
class PrepareVulnerableEnv(unittest.TestCase):
    """The vulnerable version starts from a clean state and passes its health checks."""

    @classmethod
    def setUpClass(cls):
        from unittest.mock import patch
        cls.marker = os.urandom(24).hex()
        with patch.dict(os.environ, {'OPENAI_API_KEY': cls.marker, 'PGPASSWORD': cls.marker}):
            cls.result = e1.prepare(SAMPLES / 'vulnerable')
        if isinstance(cls.result, e1.Blocked) and os.environ.get('GITHUB_ACTIONS') == 'true':
            print('::error title=E1 preparation::' + _setup_diagnostic(cls.result), flush=True)

    @classmethod
    def tearDownClass(cls):
        if isinstance(cls.result, e1.Ready):
            e1.destroy(cls.result.env)

    def setUp(self):
        self.assertIsInstance(self.result, e1.Ready, self.result)
        self.profile = self.result.profile

    def test_profile_records_mode_e1(self):
        self.assertEqual(self.profile['mode'], 'E1')

    def test_profile_records_the_pinned_cli(self):
        self.assertEqual(self.profile['tools']['supabase-cli']['version'], '2.122.0')

    def test_profile_records_each_running_service_with_an_image_digest(self):
        services = self.profile['services']
        self.assertTrue({'db', 'auth', 'rest', 'kong'} <= set(services), services)
        for name, s in services.items():
            self.assertTrue(s['image_digest'].startswith('sha256:'), (name, s))

    def test_rest_inspection_rejects_overrides_without_printing_values(self):
        image = self.profile['services']['rest']['image_digest']
        for options, command in [
                (['-e', 'GHCRTS=-M2g'], ['/bin/postgrest']),
                (['-e', 'LOCPATH=/private'], ['/bin/postgrest']),
                (['-e', 'LC_ALL=yi_US'], ['/bin/postgrest']),
                (['-e', 'GCONV_PATH=/private'], ['/bin/postgrest']),
                (['-e', 'OPENSSL_CONF=/private'], ['/bin/postgrest']),
                (['-e', 'PGSSLMODE=disable'], ['/bin/postgrest']),
                (['-e', 'SSL_CERT_FILE=/private'], ['/bin/postgrest']),
                ([], ['/bin/postgrest', '+RTS', '-M2g', '-RTS']),
                ([], ['/other'])]:
            with self.subTest(options=options, command=command):
                created = e1._run(['docker', 'create', '--network=none', *options, image, *command], timeout=60)
                self.assertEqual(created.returncode, 0)
                container = created.stdout.strip()
                try:
                    self.assertFalse(e1._rest_runtime_ok(container))
                    check = e1._run(['docker', 'container', 'inspect', '--format', e1._REST_RUNTIME_CHECK,
                                     container], timeout=60)
                    self.assertEqual(check.returncode, 0)
                    self.assertRegex(check.stdout.strip(), '^[LHX]*X[LHX]*$')
                finally:
                    self.assertEqual(e1._run(['docker', 'rm', container], timeout=60).returncode, 0)

    def test_every_v01_identity_has_a_recorded_path(self):
        identities = self.profile['identities']
        self.assertEqual(set(identities), V01_IDENTITIES)
        for name, i in identities.items():
            self.assertTrue(i['path'], name)
        self.assertEqual(identities['anonymous']['login'], 'none')
        for name in V01_IDENTITIES - {'anonymous'}:
            self.assertEqual(identities[name]['login'], 'ok', name)

    def test_legit_operation_completed(self):
        ops = self.profile['health']['legit_operations']
        self.assertEqual([(o['identity'], o['marker'], o['ok']) for o in ops],
                         [('owner', 'MARK-A-ALICE-PRIVATE', True)])

    def test_disabled_services_are_known_differences(self):
        diffs = ' '.join(self.profile['known_differences'])
        for service in ('storage', 'realtime', 'edge_runtime'):
            self.assertIn(service, diffs)

    def test_profile_holds_no_credentials(self):
        text = json.dumps(self.profile)
        env = self.result.env
        secrets_held = ([env.anon_key, env.observer['password']]
                        + [t for tokens in env.tokens.values() for t in tokens.values()])
        self.assertEqual(len(env.tokens), 5)
        for value in secrets_held:
            self.assertNotIn(value, text)
        for word in ('service_role', 'SERVICE_ROLE', 'secret key'):
            self.assertNotIn(word, text)

    def test_the_stack_publishes_no_port_and_is_reached_through_loopback_only(self):
        # TK-ENV-008, observed from Docker and from the host's sockets rather than from the profile.
        import socket
        env = self.result.env
        self.assertEqual(published_bindings(env.project_id), [])
        self.assertEqual([r._server.getsockname() for r in env.relays], [('127.0.0.1', 54321), ('127.0.0.1', 54322)])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:  # no packet is sent: this only picks a route
            s.connect(('192.0.2.1', 9))
            host_address = s.getsockname()[0]
        if not host_address.startswith('127.'):
            for port in (54321, 54322):
                with self.subTest(port=port), self.assertRaises(OSError):
                    socket.create_connection((host_address, port), timeout=3).close()

    def test_the_build_left_row_level_security_the_policies_and_the_project_files_as_they_were(self):
        # TK-ENV-005, on the real stack: what the migrations set up is what is there after the whole preparation.
        import subprocess
        env = self.result.env

        def query(sql):
            return subprocess.run(['docker', 'exec', f'supabase_db_{env.project_id}', 'psql', '-U', 'postgres', '-At', '-c', sql],
                                  capture_output=True, text=True).stdout.split('\n')
        without_rls = [t for t in query("select relname from pg_class c join pg_namespace n on n.oid = c.relnamespace "
                                        "where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity") if t]
        self.assertEqual(without_rls, [])
        from toolkit import extract
        declared = sorted(f['name'] for f in extract.extract_facts(extract.read_migrations(SAMPLES / 'vulnerable'))['facts']
                          if f['kind'] == 'policy')
        self.assertEqual(len(declared), 9)  # the migrations were read: an empty list would compare nothing
        in_database = sorted(p for p in query("select policyname from pg_policies where schemaname = 'public'") if p)
        self.assertEqual(in_database, declared)
        tracked = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=no', '--', str(SAMPLES / 'vulnerable')],
                                 capture_output=True, text=True, cwd=REPO).stdout
        self.assertEqual(tracked, '')  # no file of the project was edited (config.toml, migrations, seed)
        self.assertEqual({i['login'] for i in self.profile['identities'].values()}, {'ok', 'none'})

    def test_the_test_credentials_are_short_lived_and_stay_out_of_the_profile(self):
        # TK-SEC-009: each session says how long it lives, and no token is in the profile.
        for name, identity in self.profile['identities'].items():
            if identity['login'] == 'ok':
                with self.subTest(identity=name):
                    self.assertIsInstance(identity['session_expires_in_seconds'], int)
                    self.assertGreater(identity['session_expires_in_seconds'], 0)
                    self.assertLessEqual(identity['session_expires_in_seconds'], 24 * 3600)
        text = json.dumps(self.profile)
        for tokens in self.result.env.tokens.values():
            self.assertNotIn(tokens['access_token'], text)
            self.assertNotIn(tokens['refresh_token'], text)

    def test_no_control_credentials_in_container_configuration_or_logs(self):
        # TK-IDN-005. Never print the captured data or a password on failure.
        import subprocess
        env = self.result.env
        password = env.observer['password']
        self.assertTrue(password)
        self.assertEqual(set(self.profile['services']), {'auth', 'db', 'kong', 'rest'})
        for service in self.profile['services']:
            name = f'supabase_{service}_{env.project_id}'
            for action in ('inspect', 'logs'):
                with self.subTest(service=service, action=action):
                    reply = subprocess.run(['docker', action, name], capture_output=True, timeout=60)
                    self.assertEqual(reply.returncode, 0)
                    data = reply.stdout + reply.stderr
                    if service == 'kong':
                        self.assertFalse(b'token for request debugging:' in data)
                        self.assertFalse(b'worker_connections are not enough' in data)
                        self.assertFalse(b'worker initialization error' in data)
                        if action == 'inspect':
                            config = json.loads(reply.stdout)[0]['Config']
                            self.assertEqual(config['User'], 'kong')
                            self.assertTrue('KONG_REQUEST_DEBUG=off' in config['Env'])
                    for value in (self.marker, password):
                        self.assertFalse(value.encode() in data, 'control credential crossed service boundary')
        self.assertFalse(self.marker in json.dumps(self.profile))

    def test_the_stack_reaches_nothing_outside_by_address_or_by_name(self):
        # TK-SBX-004 negative case, from inside the application's own container. The control is a container on
        # Docker's default network: where that one reaches the outside, the failure below is the network's doing.
        import subprocess
        env = self.result.env
        db = self.profile['services']['db']
        image = db['image_digest']
        control = subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'bash', image, '-c',
                                  'timeout 8 bash -c "</dev/tcp/1.1.1.1/443" && echo OPEN; '
                                  'getent hosts example.com && echo RESOLVED'],
                                 capture_output=True, text=True, timeout=120).stdout
        self.assertIn('OPEN', control, 'the host itself reaches nothing: the check below would prove nothing')
        self.assertIn('RESOLVED', control)
        found = _probe(f'supabase_db_{env.project_id}')
        self.assertIn('CLOSED', found['outbound_ip'], found)
        self.assertIn('UNRESOLVED', found['dns'], found)

    def test_the_clis_public_default_keys_open_nothing(self):
        """〈定義：E1 隔離〉 堆疊憑證: the stack runs with this run's own JWT secret and secret key, so the CLI's built-in
        ones, known to anyone, are refused at the data API. The control: this run's own secret key is let in."""
        import base64
        import hashlib
        import hmac
        env = self.result.env

        def jwt(secret, role):
            def part(data):
                return base64.urlsafe_b64encode(data).rstrip(b'=')
            signed = part(b'{"alg":"HS256","typ":"JWT"}') + b'.' + part(json.dumps(
                {'role': role, 'iss': 'supabase-demo', 'exp': 4102444800}).encode())
            return (signed + b'.' + part(hmac.new(secret.encode(), signed, hashlib.sha256).digest())).decode()
        url = env.api_url + '/rest/v1/documents?select=title'
        defaults = {'secret key': {'apikey': 'sb_' + 'secret_' + 'N7UND0UgjKTVK-Uodkm0Hg_xSvEMPvz'},
                    'service_role JWT': {'apikey': env.anon_key, 'Authorization': 'Bearer ' + jwt(
                        'super-secret-jwt-token-with-at-least-32-characters-long', 'service_role')}}
        # The gateway may let a key it does not know through as anon, whom row level security shows no row: refused
        # or an empty list both mean the default opens nothing. A row would mean it is still service_role.
        for name, headers in defaults.items():
            with self.subTest(default=name):
                status, body = e1._http('GET', url, headers)
                rows = len(body) if status == 200 and isinstance(body, list) else None
                self.assertTrue(status in (401, 403) or rows == 0,
                                f'the default {name} got HTTP {status} with {rows} row(s)')
        status, body = e1._http('GET', url, {'apikey': env.credentials['secret_key']})
        seeded = sorted(env.recipe['test_data']['markers'])
        self.assertEqual(status, 200, "this run's own secret key is refused: the check above would prove nothing")
        self.assertEqual(sorted(row['title'] for row in body if row['title'] in seeded), seeded,
                         "this run's own secret key does not see every seeded row: it is not service_role")

    def test_profile_records_the_isolation_that_was_checked(self):
        isolation = self.profile['isolation']
        self.assertEqual((isolation['outbound'], isolation['method']), ('blocked', 'internal-network'))
        self.assertEqual(isolation['host_access'], ['127.0.0.1:54321 -> kong:8000', '127.0.0.1:54322 -> db:5432'])
        self.assertEqual(isolation['containers_checked'], sorted(self.profile['services']))
        self.assertEqual(isolation['resource_limits'], {'cpus': 2, 'memory_mb': 2048, 'pids': 1024})
        self.assertTrue(isolation['limits'])
        self.assertFalse(any('CPU' in x or 'memory' in x for x in isolation['limits']))  # limited now; the disk is not
        self.assertTrue(any('disk' in x for x in isolation['limits']))
        self.assertTrue(any("observer's password" in x and 'TK-IDN-005' in x for x in isolation['limits']))
        self.assertIsNone(self.profile['build_sandbox'])  # the sample has no build command

    def test_every_stack_container_runs_under_its_resource_limits(self):
        # TK-SBX-003, read from Docker and from inside the container, where the kernel enforces it.
        import subprocess
        env = self.result.env
        for service in self.profile['services']:
            with self.subTest(service=service):
                name = f'supabase_{service}_{env.project_id}'
                host = json.loads(subprocess.run(['docker', 'inspect', '-f', '{{json .HostConfig}}', name],
                                                 capture_output=True, text=True, timeout=60).stdout)
                self.assertEqual((host['NanoCpus'], host['Memory'], host['PidsLimit']), (2 * 10**9, 2048 * 2**20, 1024))
        inside = subprocess.run(['docker', 'exec', f'supabase_db_{env.project_id}', 'bash', '-c',
                                 'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max'],
                                capture_output=True, text=True, timeout=60).stdout.split('\n')
        self.assertEqual(inside[:3], [str(2048 * 2**20), '1024', '200000 100000'])

    def test_no_container_is_privileged_or_mounts_the_host(self):
        # TK-SBX-001, TK-SBX-002, read from Docker itself.
        import subprocess
        env = self.result.env
        names = [f'supabase_{s}_{env.project_id}' for s in self.profile['services']]
        for c in json.loads(subprocess.run(['docker', 'inspect', *names], capture_output=True, text=True).stdout):
            with self.subTest(container=c['Name']):
                self.assertIs(c['HostConfig']['Privileged'], False)
                self.assertEqual([m for m in c['Mounts'] if m['Type'] not in ('volume', 'tmpfs')], [])

    def test_running_versions_are_in_the_support_matrix(self):
        self.assertEqual(self.profile['unsupported'], [])


@needs_env
class OutsideSupportMatrixEnv(unittest.TestCase):
    """TK-SCP-001: service version and digest mismatches must block before start."""

    def test_wrong_service_version_blocks_before_start(self):
        from unittest import mock
        matrix = e1.load_matrix()
        matrix['services']['rest']['image'] = 'public.ecr.aws/supabase/postgrest:v0.0.0'
        with mock.patch.object(e1, '_create_network') as network:
            result = e1.prepare(SAMPLES / 'vulnerable', matrix=matrix)
        self.assertIsInstance(result, e1.Blocked)
        self.assertEqual(result.step, 'service_init')
        self.assertIn('postgrest', result.reason)
        network.assert_not_called()

    # TK-SCP-001
    def test_wrong_service_digest_blocks_before_start(self):
        from unittest import mock
        matrix = e1.load_matrix()
        matrix['services']['rest']['digest'] = 'sha256:' + '0' * 64
        with mock.patch.object(e1, '_create_network') as network:
            result = e1.prepare(SAMPLES / 'vulnerable', matrix=matrix)
        self.assertIsInstance(result, e1.Blocked)
        self.assertEqual(result.step, 'service_init')
        self.assertIn('postgrest', result.reason)
        network.assert_not_called()


class ServiceImageGate(unittest.TestCase):
    """TK-SUP-002: inspect every pinned service before start and every actual image before use."""

    def setUp(self):
        from unittest import mock
        self.matrix = e1.load_matrix()
        self.controllers = 'true true true'
        self.versions = (Path(__file__).parent / 'fixtures/supabase-services-2.122.0.json').read_text()
        self.pins = self.matrix['services']
        self.env = e1.Environment(SAMPLES / 'patched', 'sample', {'service_init': {'services': list(self.pins)}}, 'cli')
        self.ids = {name: 'sha256:' + str(i) * 64 for i, name in enumerate(self.pins)}
        self.images = {pin['image']: [{'Id': self.ids[name], 'RepoDigests': [
            'other@sha256:' + 'f' * 64, pin['image'].rsplit(':', 1)[0] + '@' + pin['digest']]}]
            for name, pin in self.pins.items()}
        self.kong = self.pins['kong']['compatibility']
        for name in ('kong', 'auth', 'db', 'rest'):
            pin = self.pins[name]
            self.images[pin['image']][0]['Id'] = pin['compatibility']['base_id']
            self.ids[name] = pin['compatibility']['runtime_id']
        self.cache = {}
        self.running = dict(self.ids)
        self.commands = []
        self.missing = set()
        self.refs = {pin['image'].rsplit(':', 1)[0] + '@' + pin['digest']: pin['image'] for pin in self.pins.values()}
        guard = mock.patch('toolkit.image_guard.guard')
        guard.start().return_value.__enter__.return_value.denied = False
        self.addCleanup(guard.stop)
        patcher = mock.patch.object(e1, '_run', side_effect=self.docker)
        patcher.start()
        self.addCleanup(patcher.stop)

    def docker(self, cmd, **kwargs):
        import subprocess
        self.commands.append(cmd)
        status = 0
        if cmd[:2] == ['cli', 'services']:
            result = self.versions
        elif cmd[:2] == ['docker', 'info']:
            result = self.controllers
        elif cmd[:2] == ['cli', 'start'] or cmd[:3] == ['cli', 'db', 'reset']:
            self.assertEqual(kwargs['registry'], self.env.image_registry)
            self.assertTrue(kwargs['registry'].endswith('.invalid'))
            if cmd[1] == 'start':
                self.assertIn('--exclude', cmd)
            self.running['db'] = 'sha256:' + 'e' * 64
            result = ''
        elif cmd[:3] == ['docker', 'image', 'ls']:
            result = self.cache.get(cmd[-1], '')
        elif cmd[:3] == ['docker', 'image', 'tag']:
            self.cache[cmd[-1]] = cmd[-2]
            result = ''
        elif cmd[:4] == ['docker', 'image', 'inspect', '--format']:
            if cmd[-1] in self.refs:
                image = self.refs[cmd[-1]]
                status = int(image in self.missing)
                rows = self.images[image]
                result = json.dumps(rows[0] if rows else None)
            else:
                result = cmd[-1] if cmd[-1] in self.ids.values() else self.cache[cmd[-1]]
        elif cmd[:3] == ['docker', 'image', 'inspect']:
            status = int(cmd[-1] in self.missing)
            result = json.dumps(self.images[cmd[-1]])
        elif cmd[:2] == ['docker', 'pull']:
            self.missing.remove(self.refs[cmd[-1]])
            result = ''
        elif cmd[:2] == ['docker', 'ps']:
            result = ''.join(f'supabase_{n}_sample\t{self.env.image_registry}/'
                             f'{self.pins[n]["cli_cache"]}\t\n' for n in self.running)
        elif cmd[:3] == ['docker', 'container', 'inspect'] and cmd[-2] == e1._REST_RUNTIME_CHECK:
            self.assertEqual(cmd[-1], 'supabase_rest_sample')
            result = getattr(self, 'runtime_markers', 'LH')
        elif cmd[:3] == ['docker', 'container', 'inspect']:
            result = self.running[cmd[-1].split('_')[1]]
        else:
            self.fail(f'unexpected command {cmd}')
        return subprocess.CompletedProcess(cmd, status, result, '')

    def test_missing_tag_is_fetched_and_all_repository_digests_are_considered(self):
        image = self.pins['auth']['image']
        self.missing.add(image)
        self.env.image_ids = e1._service_images(self.env, self.matrix, 'service_init')
        self.assertEqual(self.env.image_ids, self.ids)
        self.assertIn(['docker', 'pull', next(ref for ref, tag in self.refs.items() if tag == image)], self.commands)
        services = e1._running_services(self.env, self.matrix, 'health')
        self.assertEqual(services['auth']['origin_digest'], self.pins['auth']['digest'])

    def test_diagnostic_never_repeats_external_text(self):
        blocked = e1.Blocked('service_init', 'cannot pull service image postgres:private', 'secret')
        failure = e1.Blocked('service_init', 'failed to start', 'supabase_kong_private unhealthy secret')
        self.assertEqual(_setup_diagnostic(failure), 'service_init / stack / failed to start / supabase_kong_, unhealthy')
        self.assertEqual(_setup_diagnostic(blocked), 'service_init / postgres / cannot pull service image')
        self.assertEqual(_setup_diagnostic(e1.Blocked('untrusted', 'unexpected')), 'setup / stack / preparation blocked')

    def test_limits_required_before_pull(self):
        for self.controllers in ('', 'true false true', 'false true true', 'true true false', '1 1 1'):
            with self.assertRaisesRegex(e1._Stop, 'limits'):
                e1._service_images(self.env, self.matrix, 'service_init')
        self.assertFalse(any(cmd[:2] == ['docker', 'image'] for cmd in self.commands))

    def test_cli_lookup_key_cannot_substitute_for_actual_source(self):
        self.env.image_ids = e1._service_images(self.env, self.matrix, 'service_init')
        running = e1._running_services(self.env, self.matrix, 'health')
        self.assertEqual(running['db']['origin'], self.pins['db']['image'])
        self.pins['db']['digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(e1._Stop, 'verified service image'):
            e1._running_services(self.env, self.matrix, 'health')

    def test_kong_source_and_runtime_are_distinct_and_both_verified(self):
        self.env.image_ids = e1._service_images(self.env, self.matrix, 'service_init')
        kong = e1._running_services(self.env, self.matrix, 'health')['kong']
        self.assertEqual(kong['image_digest'], self.kong['runtime_id'])
        self.assertEqual(kong['origin_digest'], self.pins['kong']['digest'])
        self.running['kong'] = self.kong['base_id']
        with self.assertRaisesRegex(e1._Stop, 'verified service image'):
            e1._running_services(self.env, self.matrix, 'health')
        self.images[self.pins['kong']['image']][0]['Id'] = self.kong['runtime_id']
        with self.assertRaisesRegex(e1._Stop, 'kong security update'):
            e1._service_images(self.env, self.matrix, 'service_init')

    def test_postgrest_requires_one_locale_and_heap_marker_without_overrides(self):
        self.env.image_ids = e1._service_images(self.env, self.matrix, 'service_init')
        self.runtime_markers = 'HL'
        e1._running_services(self.env, self.matrix, 'health')
        for markers in ('', 'L', 'H', 'X', 'LHX', 'XLH', 'LLH', 'LHH', 'unexpected secret'):
            self.runtime_markers = markers
            with self.assertRaisesRegex(e1._Stop, 'PostgREST locale') as result:
                e1._running_services(self.env, self.matrix, 'health')
            self.assertNotIn('secret', str(result.exception))

    def test_wrong_cli_cache_key_stops_before_pull(self):
        self.pins['kong']['cli_cache'] = self.pins['auth']['cli_cache']
        with self.assertRaisesRegex(e1._Stop, 'invalid CLI cache'):
            e1._service_images(self.env, self.matrix, 'service_init')
        self.assertEqual(self.commands, [])

    def test_cache_must_point_to_verified_ids_and_is_not_overwritten(self):
        e1._service_images(self.env, self.matrix, 'service_init')
        self.assertTrue(self.env.image_registry.endswith('.invalid'))
        self.assertEqual(set(self.cache.values()), set(self.ids.values()))
        self.cache[next(iter(self.cache))] = 'sha256:' + 'e' * 64
        self.commands.clear()
        with self.assertRaisesRegex(e1._Stop, 'local cache differs'):
            e1._service_images(self.env, self.matrix, 'snapshot_reset')
        self.assertFalse(any(cmd[:3] == ['docker', 'image', 'tag'] for cmd in self.commands))

    def test_no_start_on_bad_or_unreadable_image(self):
        image = self.pins['rest']['image']
        for bad in ([], None, [{}], [{'Id': self.ids['rest'], 'RepoDigests': None}],
                    [{'Id': self.ids['rest'], 'RepoDigests': ['wrong@' + self.pins['rest']['digest']]}]):
            with self.subTest(bad=bad), self.assertRaises(e1._Stop):
                self.images[image] = bad
                e1._service_images(self.env, self.matrix, 'service_init')
        self.assertTrue(all(cmd[:2] in (['cli', 'services'], ['docker', 'info']) or cmd[:3] == ['docker', 'image', 'inspect']
                            for cmd in self.commands))

    def test_cli_plan_must_be_readable_complete_unique_and_match_local_tags(self):
        rows = json.loads(self.versions)
        for bad in ('invalid', '{}', '[null]', '[]', json.dumps(rows[1:]), json.dumps(rows + rows),
                    json.dumps([{**rows[0], 'local': 'wrong'}, *rows[1:]])):
            with self.subTest(bad=bad), self.assertRaises(e1._Stop):
                self.versions = bad
                e1._service_images(self.env, self.matrix, 'service_init')
        self.assertTrue(all(cmd[:2] == ['cli', 'services'] for cmd in self.commands))

    def test_service_set_must_be_complete(self):
        del self.pins['db']
        with self.assertRaises(e1._Stop):
            e1._service_images(self.env, self.matrix, 'service_init')
        self.assertEqual(self.commands, [])

    def test_start_and_reset_use_only_the_cache_and_verify_before_initialization(self):
        from unittest import mock
        self.env.image_ids = e1._service_images(self.env, self.matrix, 'service_init')
        with mock.patch.object(e1, '_create_network'), mock.patch.object(e1, '_open_relays'), \
                mock.patch.object(e1, '_read_status') as status, self.assertRaisesRegex(e1._Stop, 'verified service image'):
            e1._start(self.env, self.matrix)
        status.assert_not_called()
        self.running = dict(self.ids)
        with mock.patch.object(e1, '_seeded_markers') as seeded, self.assertRaisesRegex(e1._Stop, 'verified service image'):
            e1._reset(self.env, self.matrix)
        seeded.assert_not_called()
        self.assertEqual([cmd[1] for cmd in self.commands if cmd[0] == 'cli' and cmd[1] != 'services'], ['start', 'db'])

    def test_changed_id_blocks_reset_before_cli(self):
        self.running['db'] = 'sha256:' + 'e' * 64
        with self.assertRaisesRegex(e1._Stop, 'verified service image'):
            e1._reset(self.env, self.matrix)
        self.assertFalse(any(c[:2] == ['cli', 'db'] for c in self.commands))

    def test_missing_or_changed_running_service_is_refused(self):
        self.env.image_ids = self.ids
        self.running['db'] = 'sha256:' + 'e' * 64
        with self.assertRaises(e1._Stop):
            e1._running_services(self.env, self.matrix, 'service_init')
        del self.running['db']
        with self.assertRaises(e1._Stop):
            e1._running_services(self.env, self.matrix, 'snapshot_reset')


class ServiceImagesAgainstTheMatrix(unittest.TestCase):
    """TK-SCP-001, 〈定義：建置配方最低內容〉 服務初始化與版本核對: a service image is the pinned one when its
    registry, repository, tag and digest all match."""
    DIGEST = 'sha256:' + '1' * 64
    PINNED = {'image': 'public.ecr.aws/supabase/postgrest:v16.5', 'digest': DIGEST}

    def test_the_pinned_image_is_in_the_matrix(self):
        self.assertTrue(e1.service_in_matrix(self.PINNED, 'public.ecr.aws/supabase/postgrest:v16.5', self.DIGEST))

    def test_the_same_content_from_another_registry_is_outside_the_matrix(self):
        for image in ('ghcr.io/supabase/postgrest:v16.5', 'supabase/postgrest:v16.5',
                      'localhost:5000/supabase/postgrest:v16.5'):
            with self.subTest(image=image):
                self.assertFalse(e1.service_in_matrix(self.PINNED, image, self.DIGEST))

    def test_another_digest_tag_or_repository_is_outside_the_matrix(self):
        other = 'sha256:' + '2' * 64
        for image, digest in (('public.ecr.aws/supabase/postgrest:v16.5', other),
                              ('ghcr.io/supabase/postgrest:v16.5', other),
                              ('public.ecr.aws/supabase/postgrest:v16.6', self.DIGEST),
                              ('public.ecr.aws/supabase/postgrest', self.DIGEST),
                              ('public.ecr.aws/someone/postgrest:v16.5', self.DIGEST),
                              ('public.ecr.aws/supabase/postgrest:v16.5', '')):
            with self.subTest(image=image, digest=digest):
                self.assertFalse(e1.service_in_matrix(self.PINNED, image, digest))

    def test_a_service_the_matrix_does_not_pin_is_outside_it(self):
        for pinned in (None, {}, {'image': 'supabase/postgrest:v16.5'}, {'digest': self.DIGEST},
                       {'image': 'supabase/postgrest:v16.5', 'digest': ''}):
            with self.subTest(pinned=pinned):
                self.assertFalse(e1.service_in_matrix(pinned, 'supabase/postgrest:v16.5', pinned and pinned.get('digest') or ''))
        self.assertFalse(e1.service_in_matrix({'digest': self.DIGEST}, 'supabase/postgrest:v16.5', self.DIGEST))

    def test_every_service_of_the_support_matrix_pins_an_image_and_a_digest(self):
        for name, pinned in e1.load_matrix()['services'].items():
            with self.subTest(service=name):
                self.assertTrue(e1.service_in_matrix(pinned, pinned['image'], pinned['digest']))


def _probe(container):
    """What a container can reach, from inside it: an outside address by IP, and an outside name."""
    import subprocess

    def inside(script):
        r = subprocess.run(['docker', 'exec', container, 'bash', '-c', script], capture_output=True, text=True, timeout=60)
        return (r.stdout + r.stderr).strip().replace('\n', ' | ')[:200] or f'exit {r.returncode}'
    return {'outbound_ip': inside('timeout 8 bash -c "</dev/tcp/1.1.1.1/443" && echo OPEN || echo CLOSED'),
            'dns': inside('getent hosts example.com && echo RESOLVED || echo UNRESOLVED')}


# What `docker inspect` shows of a container that carries e1.STACK_LIMITS (TK-SBX-003).
LIMITED = {'NanoCpus': 2 * 10**9, 'Memory': 2048 * 2**20, 'PidsLimit': 1024}


def isolated_stack(project_id, network=None, **changes):
    """`docker network inspect` and `docker inspect` output of a stack that meets 〈定義：E1 隔離〉."""
    network = network or f'maz_e1_{project_id}'
    container = {'Name': f'/supabase_db_{project_id}', 'HostConfig': {'Privileged': False, **LIMITED},
                 'NetworkSettings': {'Networks': {network: {'IPAddress': '172.18.0.2'}}, 'Ports': {'5432/tcp': None}},
                 'Mounts': [{'Type': 'volume', 'Source': '/var/lib/docker/volumes/db/_data', 'Destination': '/var/lib/postgresql/data'}]}
    container.update(changes)
    return {'Internal': True}, [container]


class WhatTheIsolationRecordSaysItDoesNotCover(unittest.TestCase):
    def test_it_says_that_the_observers_password_goes_to_a_process_in_the_db_container(self):
        # TK-IDN-005: the limitation is recorded, not left to be found out
        said = [x for x in e1.ISOLATION_LIMITS if 'TK-IDN-005' in x]
        self.assertEqual(len(said), 1)
        for word in ("observer's password", 'db container', 'application under test'):
            self.assertIn(word, said[0])


class StoppingTheStackIsNotBrokenInto(unittest.TestCase):
    """〈定義：中止與清理〉 強制中斷 (#118): each way e1 stops a stack says so while it does, so that a second signal
    of the command line waits for it. Docker is replaced by stubs that record what e1.stopping() said."""

    def stopping_during(self, entry):
        from unittest import mock
        from toolkit import scan, scan_cli
        said, interrupted = [], []
        signals = scan_cli._Signals(scan.Abort(), __import__('io').StringIO())
        self.addCleanup(signals.restore)
        signals.handle(15, None)  # the abort; the next one would force the stop

        def stop(*args, **kwargs):
            said.append(e1.stopping())
            try:
                signals.handle(15, None)  # the second signal, while the stack is being stopped
            except KeyboardInterrupt:
                interrupted.append('broke in')
            return []
        env = e1.Environment(Path('/nonexistent'), 'proj', {}, cli='')
        with mock.patch.object(e1, '_stop_stack', stop), mock.patch.object(e1, '_leftovers', lambda env: []), \
                mock.patch.object(e1, '_give_back', lambda env: None), mock.patch.object(e1, '_take_host', lambda: None), \
                mock.patch.object(e1, '_give_host', lambda: None), \
                mock.patch.object(e1, '_project_config', lambda d: {'project_id': 'proj'}), \
                mock.patch.object(e1, '_clear', lambda d, p, m: stop()):
            try:
                entry(env)
            except KeyboardInterrupt:
                interrupted.append('after the stop')  # the forced stop comes once the stop is over
        return said, interrupted

    def test_destroy_a_stop_on_a_failure_path_and_clearing_a_resume_each_say_they_are_stopping(self):
        for name, entry in (('destroy', e1.destroy), ('stop on a failure path', e1._stop_quietly),
                            ('clear before a resume', lambda env: e1.clear('/nonexistent'))):
            with self.subTest(name):
                said, interrupted = self.stopping_during(entry)
                self.assertEqual(said, [True])
                self.assertEqual(interrupted, ['after the stop'])
                self.assertFalse(e1.stopping())


class IsolationProblems(unittest.TestCase):
    """〈定義：E1 隔離〉 啟動後檢查 (TK-SBX-001, TK-SBX-002, TK-SBX-004, TK-SBX-005, TK-ENV-008), on inspect output."""

    PROJECT = Path('/work/sample')
    TOOLKIT = Path('/opt/maz/toolkit')

    def problems(self, network=None, **changes):
        net, containers = isolated_stack('p', **changes)
        return e1.isolation_problems(net if network is None else network, containers, 'maz_e1_p', self.PROJECT, self.TOOLKIT)

    def test_a_stack_on_an_internal_network_with_only_volumes_has_no_problem(self):
        self.assertEqual(self.problems(), [])

    def test_a_bind_mount_from_the_project_under_test_is_allowed(self):
        self.assertEqual(self.problems(Mounts=[{'Type': 'bind', 'Source': '/work/sample/supabase/functions',
                                                'Destination': '/functions'}]), [])

    def test_a_network_that_is_not_internal_is_a_problem(self):
        for network in ({'Internal': False}, {}, [], 'x'):
            with self.subTest(network=network):
                self.assertTrue(any('not internal' in p for p in self.problems(network=network)))

    def test_a_privileged_container_is_a_problem(self):
        for host in ({'Privileged': True}, {}, None):
            with self.subTest(host=host):
                self.assertTrue(any('privileged' in p for p in self.problems(HostConfig=host and {**LIMITED, **host})))

    def test_a_container_without_every_resource_limit_is_a_problem(self):
        # TK-SBX-003: CPU, memory and process limits, each read back from Docker
        for missing in LIMITED:
            for value in (0, None, LIMITED[missing] * 2):
                with self.subTest(missing=missing, value=value):
                    found = self.problems(HostConfig={'Privileged': False, **LIMITED, missing: value})
                    self.assertTrue(any('resource limits not in force' in p and missing in p for p in found), found)
        self.assertEqual(e1.STACK_LIMITS, {'cpus': 2, 'memory_mb': 2048, 'pids': 1024})

    def test_a_container_on_another_network_is_a_problem(self):
        for networks in ({'maz_e1_p': {}, 'bridge': {}}, {'host': {}}, {}):
            with self.subTest(networks=networks):
                found = self.problems(NetworkSettings={'Networks': networks})
                self.assertTrue(any('attached to' in p for p in found), found)

    def test_a_published_port_is_a_problem(self):
        settings = {'Networks': {'maz_e1_p': {}}, 'Ports': {'5432/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '54322'}]}}
        self.assertTrue(any('publishes' in p for p in self.problems(NetworkSettings=settings)))

    # TK-ARC-002: the application may not control the host.
    def test_the_docker_control_socket_is_a_problem_whatever_the_mount_type(self):
        for mount in ({'Type': 'bind', 'Source': '/var/run/docker.sock', 'Destination': '/var/run/docker.sock'},
                      {'Type': 'volume', 'Source': '/x', 'Destination': '/run/docker.sock'}):
            with self.subTest(mount=mount):
                self.assertTrue(any('control socket' in p for p in self.problems(Mounts=[mount])))

    def test_a_host_path_outside_the_project_is_a_problem(self):
        for source in ('/home/user', '/home/user/.ssh', '/home/user/.aws', '/', '/work', '/work/sample-other', ''):
            with self.subTest(source=source):
                found = self.problems(Mounts=[{'Type': 'bind', 'Source': source, 'Destination': '/x'}])
                self.assertTrue(any('outside the project' in p for p in found), found)

    def test_a_mount_that_reaches_the_control_area_is_a_problem_even_inside_the_project(self):
        net, containers = isolated_stack('p', Mounts=[{'Type': 'bind', 'Source': '/work/sample', 'Destination': '/x'}])
        for toolkit in ('/work/sample/toolkit', '/work/sample'):
            with self.subTest(toolkit=toolkit):
                found = e1.isolation_problems(net, containers, 'maz_e1_p', self.PROJECT, Path(toolkit))
                self.assertTrue(any('outside the project' in p for p in found), found)

    def test_what_cannot_be_read_is_a_problem_not_a_pass(self):
        self.assertTrue(any('mounts could not be read' in p for p in self.problems(Mounts=None)))
        for containers in ([], None, ['x']):
            with self.subTest(containers=containers):
                self.assertTrue(e1.isolation_problems({'Internal': True}, containers, 'maz_e1_p', self.PROJECT, self.TOOLKIT))

    def test_extra_capabilities_devices_pid_ipc_and_symlink_mounts_are_problems(self):
        for field, value, needle in (
            ('CapAdd', ['SYS_ADMIN'], 'capabilities'),
            ('Devices', [{'PathOnHost': '/dev/kvm'}], 'devices'),
            ('PidMode', 'host', 'PidMode'),
            ('IpcMode', 'host', 'IpcMode'),
        ):
            with self.subTest(field=field):
                found = self.problems(HostConfig={field: value})
                self.assertTrue(any(needle in p for p in found), found)
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / 'proj'
            proj.mkdir()
            outside = Path(d) / 'secret.txt'
            outside.write_text('secret')
            link = proj / 'link.txt'
            link.symlink_to(outside)
            net, containers = isolated_stack('p', Mounts=[{'Type': 'bind', 'Source': str(link), 'Destination': '/x'}])
            found = e1.isolation_problems(net, containers, 'maz_e1_p', proj, self.TOOLKIT)
            self.assertTrue(any('outside the project' in p for p in found), found)

    def test_source_digest_and_clear_refuse_symlinks_and_bad_project_id(self):
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / 'proj'
            (proj / 'supabase').mkdir(parents=True)
            outside = Path(d) / 'outside.txt'
            outside.write_text('outside')
            (proj / 'bad_link').symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                e1.source_digest(proj)
            (proj / 'bad_link').unlink()
            (proj / 'supabase' / 'config.toml').write_text('project_id = "../evil"\n')
            with self.assertRaisesRegex(RuntimeError, 'project_id'):
                e1.clear(proj)

    def test_read_status_rejects_non_loopback_api_url(self):
        import subprocess
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / 'proj'
            (proj / 'supabase').mkdir(parents=True)
            (proj / 'supabase' / 'config.toml').write_text('project_id = "ok"\n[api]\nport = 54321\n')
            env = e1.Environment(proj, 'ok', {}, 'supabase')
            bad = subprocess.CompletedProcess([], 0, '{"API_URL": "http://169.254.169.254:54321", "ANON_KEY": "k"}', '')
            with mock.patch.object(e1, '_run', return_value=bad):
                with self.assertRaisesRegex(e1._Stop, 'does not target the local E1 relay'):
                    e1._read_status(env)

    def test_create_observer_defaults_unqualified_table_schema_to_public(self):
        from unittest import mock
        env = e1.Environment(Path('/tmp'), 'ok', {'observer': {'select_on': ['documents', 'app.items']}}, 'supabase')
        seen_sql = []
        with mock.patch.object(e1, '_psql', side_effect=lambda e, sql: seen_sql.append(sql) or ''), \
                mock.patch.object(e1, '_db_address', return_value='127.0.0.1'):
            e1._create_observer(env)
        self.assertIn('grant usage on schema public to maz_observer;', seen_sql[0])
        self.assertIn('grant usage on schema app to maz_observer;', seen_sql[0])
        self.assertNotIn('grant usage on schema documents to maz_observer;', seen_sql[0])


class Relays(unittest.TestCase):
    """〈定義：E1 隔離〉 宿主機入口: toolkit.forward.Relay, against a server on the loopback interface."""

    def setUp(self):
        import socket
        import threading
        from toolkit import forward
        self.forward, self.socket = forward, socket
        self.upstream = socket.socket()
        self.upstream.bind(('127.0.0.1', 0))
        self.upstream.listen(4)
        self.addCleanup(self.upstream.close)

        def reverse():
            while True:
                try:
                    c, _ = self.upstream.accept()
                except OSError:
                    return
                c.sendall(c.recv(100)[::-1])
                c.close()
        threading.Thread(target=reverse, daemon=True).start()

    def relay(self, lookup):
        probe = self.socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        relay = self.forward.Relay(port, lookup, self.upstream.getsockname()[1])
        self.addCleanup(relay.close)
        return relay

    def ask(self, port):
        with self.socket.create_connection(('127.0.0.1', port), timeout=5) as s:
            try:
                s.sendall(b'abc')
                return s.recv(100)
            except ConnectionError:  # closed with the request unread: a reset, not an answer
                return b''

    def test_a_connection_is_passed_to_the_address_looked_up(self):
        self.assertEqual(self.ask(self.relay(lambda: '127.0.0.1').port), b'cba')

    def test_a_target_that_is_not_there_closes_the_connection_and_the_relay_goes_on(self):
        answers = iter(['', '127.0.0.1'])
        relay = self.relay(lambda: next(answers))
        self.assertEqual(self.ask(relay.port), b'')
        self.assertEqual(self.ask(relay.port), b'cba')

    def test_a_lookup_that_raises_closes_the_connection(self):
        def lookup():
            raise RuntimeError('docker is gone')
        self.assertEqual(self.ask(self.relay(lookup).port), b'')

    def test_it_listens_on_the_loopback_interface_only(self):
        relay = self.relay(lambda: '127.0.0.1')
        self.assertEqual(relay._server.getsockname()[0], '127.0.0.1')  # TK-ENV-008

    def test_the_port_is_free_again_once_closed(self):
        relay = self.relay(lambda: '127.0.0.1')  # its accept() is already waiting in another thread
        relay.close()
        with self.assertRaises(ConnectionRefusedError):
            self.socket.create_connection(('127.0.0.1', relay.port), timeout=5)
        again = self.socket.socket()  # no SO_REUSEADDR: a listener left behind would refuse this
        self.addCleanup(again.close)
        again.bind(('127.0.0.1', relay.port))

    def test_a_port_already_taken_is_an_error(self):
        relay = self.relay(lambda: '127.0.0.1')
        with self.assertRaises(OSError):
            self.forward.Relay(relay.port, lambda: '127.0.0.1', 1)

    def test_a_connection_of_another_user_is_closed_before_it_reaches_the_stack(self):
        """〈定義：E1 隔離〉 宿主機入口: the database behind the relay keeps the CLI's default password, so only the
        toolkit's own user gets through. Here the relay admits another uid than this process's."""
        looked_up = []
        relay = self.relay(lambda: looked_up.append(1) or '127.0.0.1')
        relay.uid = os.getuid() + 1
        self.assertEqual(self.ask(relay.port), b'')
        self.assertEqual((relay.refused, looked_up), (1, []))
        relay.uid = os.getuid()
        self.assertEqual(self.ask(relay.port), b'cba')

    def test_the_owner_of_a_connection_is_read_from_the_kernels_socket_table(self):
        with self.socket.create_connection(('127.0.0.1', self.upstream.getsockname()[1]), timeout=5) as s:
            self.assertEqual(self.forward.peer_uid(s.getsockname()[:2], s.getpeername()[:2]), os.getuid())

    def test_the_socket_tables_are_read_as_the_kernel_writes_them(self):
        """/proc/net/tcp and tcp6 give addresses as 32-bit words in host byte order; the owner is the eighth field.
        Only the socket from the peer's address to the listening one counts, not the accepted one beside it."""
        import struct
        word = lambda a, b, c, d: f'{struct.unpack("=I", bytes([a, b, c, d]))[0]:08X}'
        loop = word(127, 0, 0, 1)
        header = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
        tcp = header + (f'   0: {loop}:D431 {loop}:9C40 01 00000000:00000000 00:00000000 00000000  1000 0 1\n'
                        f'   1: {loop}:9C40 {loop}:D431 01 00000000:00000000 00:00000000 00000000  1001 0 2\n')
        mapped = word(0, 0, 0, 0) * 2 + word(0, 0, 0xFF, 0xFF) + loop
        tcp6 = header + f'   0: {mapped}:D432 {mapped}:9C40 01 00000000:00000000 00:00000000 00000000  1002 0 3\n'
        tables = {'/proc/net/tcp': tcp, '/proc/net/tcp6': tcp6}
        read = tables.__getitem__
        self.assertEqual(self.forward.peer_uid(('127.0.0.1', 0xD431), ('127.0.0.1', 0x9C40), read), 1000)
        self.assertEqual(self.forward.peer_uid(('127.0.0.1', 0xD432), ('127.0.0.1', 0x9C40), read), 1002)
        self.assertIsNone(self.forward.peer_uid(('127.0.0.1', 0xD433), ('127.0.0.1', 0x9C40), read))

        def unreadable(path):
            raise PermissionError(path)
        self.assertIsNone(self.forward.peer_uid(('127.0.0.1', 0xD431), ('127.0.0.1', 0x9C40), unreadable))


class StackCredentialsAndJudgedObjects(unittest.TestCase):
    """〈定義：E1 隔離〉 堆疊憑證 and 判定所讀的資料庫物件, below prepare: the shapes and the rules themselves."""

    CLEAN = {'relations': [['public.documents', 'r', 0, []]], 'event_triggers': [], 'catalog': []}

    def test_each_run_makes_credentials_of_the_clis_shape_never_the_same_twice(self):
        a, b = e1.new_credentials(), e1.new_credentials()
        self.assertRegex(a['jwt_secret'], r'\A[0-9a-f]{64}\Z')
        self.assertRegex(a['secret_key'], r'\Asb_secret_[A-Za-z0-9]{22}_[A-Za-z0-9]{8}\Z')
        self.assertNotEqual(a, b)
        self.assertEqual(set(a), set(e1.CREDENTIAL_ENV))
        self.assertEqual(set(a), set(e1.CREDENTIAL_STATUS))

    def test_a_command_gets_the_credentials_by_name_past_the_child_environment_filter(self):
        import subprocess
        from unittest import mock
        seen = {}

        def fake(cmd, **kwargs):
            seen.update(kwargs['env'])
            return subprocess.CompletedProcess(cmd, 0, '', '')
        credentials = e1.new_credentials()
        with mock.patch('subprocess.run', side_effect=fake):
            e1._run(['supabase', 'status'], credentials=credentials)
        self.assertEqual(seen['SUPABASE_AUTH_JWT_SECRET'], credentials['jwt_secret'])
        self.assertEqual(seen['SUPABASE_AUTH_SECRET_KEY'], credentials['secret_key'])
        seen.clear()
        with mock.patch('subprocess.run', side_effect=fake):
            e1._run(['docker', 'ps'])
        self.assertFalse({'SUPABASE_AUTH_JWT_SECRET', 'SUPABASE_AUTH_SECRET_KEY'} & set(seen))

    def test_the_status_of_a_stack_that_kept_the_default_secret_key_blocks(self):
        import subprocess
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d)
            (proj / 'supabase').mkdir()
            (proj / 'supabase' / 'config.toml').write_text('project_id = "ok"\n')
            env = e1.Environment(proj, 'ok', {}, 'supabase', credentials=e1.new_credentials())
            status = {'API_URL': 'http://127.0.0.1:54321', 'ANON_KEY': 'k', 'JWT_SECRET': env.credentials['jwt_secret'],
                      'SECRET_KEY': 'sb_' + 'secret_' + 'N7UND0UgjKTVK-Uodkm0Hg_xSvEMPvz'}
            with mock.patch.object(e1, '_run', return_value=subprocess.CompletedProcess([], 0, json.dumps(status), '')):
                with self.assertRaisesRegex(e1._Stop, 'does not use the secret_key made for this run') as stopped:
                    e1._read_status(env)
            self.assertNotIn('sb_secret_', str(stopped.exception.blocked))
            bare = {'API_URL': 'http://127.0.0.1:54321', 'ANON_KEY': 'k'}  # a status that shows neither
            with mock.patch.object(e1, '_run', return_value=subprocess.CompletedProcess([], 0, json.dumps(bare), '')):
                with self.assertRaisesRegex(e1._Stop, 'does not use the jwt_secret and secret_key made for this run'):
                    e1._read_status(env)
            status['SECRET_KEY'] = env.credentials['secret_key']
            with mock.patch.object(e1, '_run', return_value=subprocess.CompletedProcess([], 0, json.dumps(status), '')):
                e1._read_status(env)
            self.assertEqual(env.api_url, 'http://127.0.0.1:54321')

    def test_cli_output_is_masked_of_this_runs_credentials(self):
        env = e1.Environment(Path('.'), 'ok', {}, 'supabase', credentials=e1.new_credentials())
        text = f'JWT secret: {env.credentials["jwt_secret"]}\nSecret key: {env.credentials["secret_key"]}\nfailed'
        self.assertEqual(e1._said(env, text), 'JWT secret: [stack credential]\nSecret key: [stack credential]\nfailed')

    def test_the_judged_tables_are_the_documents_and_what_the_observer_may_read(self):
        recipe = {'observer': {'select_on': ['documents', 'memberships', 'app.items']}}
        self.assertEqual(e1.judged_tables(recipe), ['app.items', 'public.documents', 'public.memberships'])
        self.assertEqual(e1.judged_tables({}), ['public.documents'])
        sql = e1.JUDGED_SQL.format(names=', '.join(f"('{t}')" for t in e1.judged_tables(recipe)))
        self.assertIn("values ('app.items'), ('public.documents'), ('public.memberships')", sql)
        self.assertTrue(sql.startswith('set search_path = pg_catalog, pg_temp;'))

    def found(self, **changes):
        return {**copy.deepcopy(self.CLEAN), **changes}

    def test_plain_tables_and_nothing_else_pass(self):
        self.assertEqual(e1.judged_problems(self.found()), ([], []))

    def test_a_view_a_rule_or_a_missing_table_is_a_problem(self):
        for relation, said in ((['public.documents', 'v', 1, []], "is not a plain table (relkind 'v')"),
                               (['public.documents', 'm', 0, []], "is not a plain table (relkind 'm')"),
                               (['public.documents', 'r', 2, []], 'has 2 rule(s)'),
                               (['public.documents', None, 0, []], 'does not exist')):
            with self.subTest(relation=relation):
                problems, _ = e1.judged_problems(self.found(relations=[relation]))
                self.assertEqual(len(problems), 1)
                self.assertIn(said, problems[0])

    def test_a_trigger_on_a_judged_table_is_a_note_not_a_problem(self):
        """The side-effect-on-denial sample makes its side effect with one; the observer reads what it wrote."""
        problems, notes = e1.judged_problems(self.found(relations=[['public.documents', 'r', 0, ['touch_on_any_update']]]))
        self.assertEqual(problems, [])
        self.assertEqual(len(notes), 1)
        self.assertIn('public.documents: touch_on_any_update', notes[0])

    def test_an_event_trigger_or_an_object_added_to_pg_catalog_is_a_problem(self):
        problems, _ = e1.judged_problems(self.found(event_triggers=[['on_login', 'login', 'postgres']],
                                                    catalog=['function pg_catalog.jsonb_build_array(text,text)']))
        self.assertEqual(len(problems), 2)
        self.assertIn('event trigger on_login (login, owned by postgres)', problems[0])
        self.assertIn('function pg_catalog.jsonb_build_array(text,text) in pg_catalog', problems[1])

    def test_a_check_that_cannot_be_read_blocks_the_step_it_runs_in(self):
        from unittest import mock
        env = e1.Environment(Path('.'), 'ok', {}, 'supabase')
        for reply in ('SET\n', 'SET\nnot json\n', 'SET\n{"relations": [["public.documents"]]}\n'):
            with self.subTest(reply=reply), mock.patch.object(e1, '_psql', return_value=reply):
                with self.assertRaisesRegex(e1._Stop, 'cannot check the database objects') as stopped:
                    e1._check_judged_relations(env, 'snapshot_reset')
                self.assertEqual(stopped.exception.blocked.step, 'snapshot_reset')
        with mock.patch.object(e1, '_psql', side_effect=e1._CommandFailed('psql: TimeoutExpired')):
            with self.assertRaisesRegex(e1._Stop, 'cannot check the database objects'):
                e1._check_judged_relations(env, 'service_init')
        clean = 'SET\n' + json.dumps({**self.CLEAN, 'relations': [['public.documents', 'r', 0, ['t']]]}) + '\n'
        with mock.patch.object(e1, '_psql', return_value=clean):
            notes = e1._check_judged_relations(env, 'service_init')
        self.assertEqual(len(notes), 1)


class SampleVersions(unittest.TestCase):
    """TK-VAL-001: the sample versions differ only in their document policies."""

    SHARED = ['supabase/migrations/20261031000001_schema.sql', 'supabase/seed.sql']

    # TK-VAL-001
    def test_shared_schema_and_seed_are_identical(self):
        for rel in self.SHARED:
            with self.subTest(file=rel):
                contents = {v: (SAMPLES / v / rel).read_bytes() for v in SAMPLE_VERSIONS}
                self.assertEqual(len(set(contents.values())), 1, rel)


@needs_env
class PrepareOtherVersionsEnv(unittest.TestCase):
    EXPECTED_LEGIT_OPERATIONS = {
        'patched': [('owner', 'MARK-A-ALICE-PRIVATE', True)],
        'legit': [('owner', 'MARK-A-ALICE-PRIVATE', True), ('same_tenant_non_owner', 'MARK-A-ALICE-SHARED', True)],
    }

    def test_version_prepares_and_passes_health_checks(self):
        for version, expected in self.EXPECTED_LEGIT_OPERATIONS.items():
            with self.subTest(version=version):
                result = e1.prepare(SAMPLES / version)
                try:
                    self.assertIsInstance(result, e1.Ready, result)
                    ops = result.profile['health']['legit_operations']
                    self.assertEqual([(o['identity'], o['marker'], o['ok']) for o in ops], expected)
                    self.assertEqual(result.profile['unsupported'], [])
                finally:
                    if isinstance(result, e1.Ready):
                        e1.destroy(result.env)


# The markers written by the samples' seed.sql (literal, not read back from the recipe).
# In the order document_titles() reads them: by title.
SEED_MARKERS = ['MARK-A-ALICE-PRIVATE', 'MARK-A-ALICE-SHARED', 'MARK-A-ALICE-SHARED-TO-B', 'MARK-A-DAVE-PRIVATE',
                'MARK-A-ERIN-PRIVATE', 'MARK-B-CAROL-PRIVATE']


def document_titles(project_id):
    """Titles in the documents table, read from the database container."""
    import subprocess
    r = subprocess.run(['docker', 'exec', f'supabase_db_{project_id}', 'psql', '-U', 'postgres', '-At', '-c',
                        'select title from public.documents order by title'], capture_output=True, text=True)
    return r.stdout.split()


def delete_as(env, identity, marker):
    import urllib.request
    req = urllib.request.Request(f'{env.api_url}/rest/v1/documents?title=eq.{marker}', method='DELETE', headers={
        'apikey': env.anon_key, 'Authorization': 'Bearer ' + env.tokens[identity]['access_token'],
        'Prefer': 'return=representation'})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


@needs_env
class ResetEnv(unittest.TestCase):
    """快照與重置: after a reset the state equals the initial seed, and the identities work again."""

    # TK-SBX-009: state after a write and reset is the seeded state.
    def test_reset_restores_the_seed_state(self):
        result = e1.prepare(SAMPLES / 'patched')
        self.assertIsInstance(result, e1.Ready, result)
        env = result.env
        try:
            self.assertEqual(document_titles(env.project_id), SEED_MARKERS)
            deleted = delete_as(env, 'owner', 'MARK-A-ALICE-SHARED')
            self.assertEqual([d['title'] for d in deleted], ['MARK-A-ALICE-SHARED'])
            self.assertEqual(document_titles(env.project_id), [m for m in SEED_MARKERS if m != 'MARK-A-ALICE-SHARED'])

            after = e1.reset(env)
            self.assertIsInstance(after, e1.Ready, after)
            self.assertEqual(document_titles(env.project_id), SEED_MARKERS)
            # 〈定義：環境建置的量測〉: one recovery, and every identity logged in a second time.
            self.assertEqual(env.measure['recovery'], {'attempts': 1, 'successes': 1})
            self.assertEqual(set(map(str, env.measure['authentication'].values())), {str({'attempts': 2, 'successes': 2})})
            self.assertEqual(env.measure['health'], {'attempts': 2, 'successes': 2})
            self.assertTrue(all(o['ok'] for o in after.profile['health']['legit_operations']))
            self.assertEqual(after.profile['identities']['owner']['login'], 'ok')
            self.assertEqual(published_bindings(env.project_id), [])
            self.assertEqual(after.profile['isolation']['outbound'], 'blocked')  # checked again after the reset
            self.assertEqual(after.profile['isolation']['resource_limits'], e1.STACK_LIMITS)  # and limited again
        finally:
            e1.destroy(env)


def leftovers(project_id):
    """Containers, volumes and networks of the project still known to Docker."""
    import subprocess

    def ls(*cmd):
        return subprocess.run(['docker', *cmd], capture_output=True, text=True).stdout.split()
    return {
        'containers': [n for n in ls('ps', '-a', '--format', '{{.Names}}') if n.endswith('_' + project_id)],
        'volumes': [v for v in ls('volume', 'ls', '--format', '{{.Name}}') if v.endswith('_' + project_id)],
        'networks': [n for n in ls('network', 'ls', '--format', '{{.Name}}') if n.endswith('_' + project_id)],
    }


@needs_env
class BuildInTheSandboxEnv(unittest.TestCase):
    """TK-SBX-008 through prepare(): the recipe's build commands run in the sandbox before any service starts."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def prepare(self, commands, resources=None):
        def change(r):
            r['source_build'].update(build_commands=commands, build_image='busybox')
            if resources:
                r['source_build']['resources'] = resources
        self.src = failing_copy(self.tmp.name, recipe_change=change)
        # Only the disposable sample needs to be readable by the unprivileged build user.
        # copytree preserves a restrictive checkout umask (0700/0600 on some hosts).
        for path in [self.src, *self.src.rglob('*')]:
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
        self.before = sorted(p.relative_to(self.src).as_posix() for p in self.src.rglob('*'))
        return e1.prepare(self.src)

    def test_a_build_that_completes_is_recorded_and_the_environment_is_prepared(self):
        result = self.prepare(['test -f /src/supabase/config.toml', 'cp supabase/seed.sql built.sql && test -s built.sql'])
        self.assertIsInstance(result, e1.Ready, result)
        try:
            build = result.profile['build_sandbox']
            self.assertEqual([(c['exit_code'], c['limit']) for c in build['commands']], [(0, None), (0, None)])
            self.assertEqual((build['network'], build['user']), ('none', '65534:65534'))
            self.assertEqual(build['image'], e1.load_matrix()['build_images']['busybox']['compatibility']['runtime_id'])
            self.assertEqual(build['limits'], {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024, 'seconds': 600})
            self.assertTrue(build['not_covered'])
            self.assertNotIn('output', json.dumps(build))
            self.assertEqual(result.env.measure['build'], {'attempts': 1, 'successes': 1})
            # the build wrote into its own work area: nothing of it is in the source
            after = sorted(p.relative_to(self.src).as_posix() for p in self.src.rglob('*')
                           if not any(part.startswith('.') for part in p.relative_to(self.src).parts))
            self.assertEqual(after, [x for x in self.before if not any(part.startswith('.') for part in Path(x).parts)])
        finally:
            self.assertEqual(e1.destroy(result.env), [])
        self.assertEqual(leftovers('maz-failure-sample'), {'containers': [], 'volumes': [], 'networks': []})

    def test_a_build_over_a_limit_blocks_source_build_and_no_service_is_started(self):
        result = self.prepare(['echo before', 'tail /dev/zero'], {'build': {'memory_mb': 64, 'disk_mb': 8}})
        self.assertEqual((type(result), result.step), (e1.Blocked, 'source_build'), result)
        self.assertIn('build command 2 ran into the memory limit', result.reason)
        self.assertIn('[build command 2]', result.detail)
        self.assertEqual(result.measure['build'], {'attempts': 1, 'successes': 0})
        self.assertEqual(result.measure['initialization'], {'attempts': 0, 'successes': 0})
        self.assertEqual(leftovers('maz-failure-sample'), {'containers': [], 'volumes': [], 'networks': []})

    # TK-SBX-008
    def test_a_build_that_tries_to_reach_outside_fails_and_blocks_source_build(self):
        result = self.prepare(['wget -q -T 5 -O /dev/null http://1.1.1.1/'])
        self.assertEqual((type(result), result.step), (e1.Blocked, 'source_build'), result)
        self.assertIn('build command 1 failed', result.reason)
        self.assertEqual(leftovers('maz-failure-sample'), {'containers': [], 'volumes': [], 'networks': []})


@needs_env
class DestroyEnv(unittest.TestCase):
    """快照與重置：清理與銷毀."""

    def test_destroy_removes_containers_volumes_and_network(self):
        result = e1.prepare(SAMPLES / 'vulnerable')
        self.assertIsInstance(result, e1.Ready, result)
        project_id = result.env.project_id
        self.assertTrue(leftovers(project_id)['containers'])
        self.assertEqual(e1.destroy(result.env), [])  # TK-ENV-003: checked, nothing is left
        self.assertEqual(leftovers(project_id), {'containers': [], 'volumes': [], 'networks': []})
        self.assertFalse(result.env.usable)
        self.assertEqual(result.env.relays, [])

    def test_a_destroy_that_stops_nothing_names_what_is_left_and_the_environment_is_not_reused(self):
        from unittest import mock
        result = e1.prepare(SAMPLES / 'vulnerable')
        self.assertIsInstance(result, e1.Ready, result)
        env = result.env
        try:
            with mock.patch.object(e1, '_stop_stack', return_value=['supabase stop: exit 1: simulated']):
                left = e1.destroy(env)
            self.assertIn(f'container supabase_db_{env.project_id}', left)
            self.assertIn(f'network {env.network}', left)
            self.assertTrue(any(x.startswith('volume ') for x in left), left)
            self.assertIn('while stopping: supabase stop: exit 1: simulated', left)
            env.usable = False  # what the real stop does first
            again = e1.reset(env)
            self.assertEqual((type(again), again.step), (e1.Blocked, 'snapshot_reset'))  # TK-SBX-010
        finally:
            self.assertEqual(e1.destroy(env), [])

    def test_clear_removes_a_stack_an_earlier_run_left_running(self):
        # 〈定義：續跑〉 續跑前的確認: a run that was killed leaves its stack; the next one removes it first.
        result = e1.prepare(SAMPLES / 'vulnerable')
        self.assertIsInstance(result, e1.Ready, result)
        project_id = result.env.project_id
        try:
            for relay in result.env.relays:  # what the death of the earlier process does to its relays
                relay.close()
            self.assertTrue(leftovers(project_id)['containers'])
            self.assertEqual(e1.clear(SAMPLES / 'vulnerable'), 'removed')
            self.assertEqual(leftovers(project_id), {'containers': [], 'volumes': [], 'networks': []})
            self.assertEqual(e1.clear(SAMPLES / 'vulnerable'), 'absent')
        finally:
            e1.destroy(result.env)

    def test_logging_out_ends_the_sessions_refresh_tokens(self):
        # 〈定義：中止與清理〉 撤銷測試憑證, against the real auth service.
        from toolkit import environment
        ready = environment.prepare(SAMPLES / 'vulnerable')
        self.assertIsInstance(ready, e1.Ready, ready)
        ops = ready.env
        try:
            env = ops._env
            held = {name: dict(tokens) for name, tokens in env.tokens.items()}
            self.assertTrue(held)
            self.assertEqual(set(ops.revoke_sessions().values()), {'revoked'})
            self.assertEqual(env.tokens, {})
            for name, tokens in held.items():
                with self.subTest(identity=name):
                    status, _ = e1._http('POST', f'{env.api_url}/auth/v1/token?grant_type=refresh_token',
                                         {'apikey': env.anon_key}, {'refresh_token': tokens['refresh_token']})
                    self.assertNotEqual(status, 200)
                    self.assertNotEqual(status, 0)  # the auth service answered: it refused
        finally:
            self.assertEqual(ops.destroy(), [])


def failing_copy(d, version='vulnerable', recipe_change=None, file_change=None, config_change=None):
    """Copy a sample into d with one deliberate fault; source changes are re-pinned like a recipe author would.
    config_change, if given, maps the text of supabase/config.toml to the text it is to have."""
    import shutil
    dst = Path(d) / 'sample'
    shutil.copytree(SAMPLES / version, dst, ignore=shutil.ignore_patterns('.temp', '.branches'))
    config = dst / 'supabase' / 'config.toml'
    text = config.read_text(encoding='utf-8').replace(
        f'project_id = "maz-object-authz-{version}"', 'project_id = "maz-failure-sample"')
    config.write_text(config_change(text) if config_change else text, encoding='utf-8')
    if file_change:
        rel, append = file_change
        with open(dst / rel, 'a', encoding='utf-8') as f:
            f.write(append)
    recipe = json.loads((dst / e1.RECIPE_FILE).read_text(encoding='utf-8'))
    recipe['source_build']['source_digest'] = e1.source_digest(dst)
    if recipe_change:
        recipe_change(recipe)
    write_recipe(dst, recipe)
    return dst


@needs_env
class StepFailuresEnv(unittest.TestCase):
    """〈定義：建置配方最低內容〉「失敗時處理」 for each step."""

    def assert_blocked(self, result, step, reason_part):
        self.assertIsInstance(result, e1.Blocked, result)
        self.assertEqual(result.step, step, result)
        self.assertIn(reason_part, result.reason)
        self.assertEqual(leftovers('maz-failure-sample'), {'containers': [], 'volumes': [], 'networks': []})

    def test_broken_migration_blocks_service_init_and_keeps_the_error(self):
        with tempfile.TemporaryDirectory() as d:
            src = failing_copy(d, file_change=('supabase/migrations/20261031000002_document_policies.sql',
                                               '\nthis is not sql;\n'))
            result = e1.prepare(src)
        self.assert_blocked(result, 'service_init', 'failed to start')
        self.assertIn('syntax error', result.detail)

    def test_migration_not_listed_in_the_recipe_is_never_applied_silently(self):
        with tempfile.TemporaryDirectory() as d:
            src = failing_copy(d, recipe_change=lambda r: r['service_init']['migrations'].pop())
            result = e1.prepare(src)
        self.assert_blocked(result, 'service_init', 'differ from the recipe')

    def test_missing_seeded_resource_blocks_test_data(self):
        with tempfile.TemporaryDirectory() as d:
            src = failing_copy(d, recipe_change=lambda r: r['test_data']['markers'].append('MARK-NOT-SEEDED'))
            result = e1.prepare(src)
        self.assert_blocked(result, 'test_data', 'MARK-NOT-SEEDED')

    def test_identity_without_an_account_blocks_auth(self):
        def change(r):
            r['auth']['identities'][1]['email'] = 'nobody@tenant-a.test'
        with tempfile.TemporaryDirectory() as d:
            result = e1.prepare(failing_copy(d, recipe_change=change))
        self.assert_blocked(result, 'auth', 'owner')

    def test_failed_legit_operation_blocks_even_with_the_api_up(self):
        # In the patched version a same-tenant non-owner must not read the owner's private document.
        def change(r):
            r['health']['legit_operations'].append(
                {'identity': 'same_tenant_non_owner', 'read': 'documents', 'marker': 'MARK-A-ALICE-PRIVATE'})
        with tempfile.TemporaryDirectory() as d:
            result = e1.prepare(failing_copy(d, version='patched', recipe_change=change))
        self.assert_blocked(result, 'health', 'legit operation failed')

    def test_failed_reset_isolates_the_environment(self):
        with tempfile.TemporaryDirectory() as d:
            src = failing_copy(d)
            ready = e1.prepare(src)
            self.assertIsInstance(ready, e1.Ready, ready)
            with open(src / 'supabase' / 'seed.sql', 'a', encoding='utf-8') as f:
                f.write('\nthis is not sql;\n')
            result = e1.reset(ready.env)
            self.assert_blocked(result, 'snapshot_reset', 'environment isolated')
            self.assertFalse(ready.env.usable)
            again = e1.reset(ready.env)
            self.assertEqual((again.step, 'must not be reused' in again.reason), ('snapshot_reset', True))


def psql_as(env, role, password, sql):
    """Run SQL as a login role over the network address the observer uses; returns (ok, output).

    Not 127.0.0.1: the db image trusts loopback connections without checking the password.
    """
    from toolkit import transport
    r = transport.docker_exec(f'supabase_db_{env.project_id}',
                              ['psql', '-X', '-h', env.observer['host'], '-U', role, '-d', 'postgres', '-At',
                               '-v', 'ON_ERROR_STOP=1', '-c', sql], env={'PGPASSWORD': password})
    return r.returncode == 0, (r.stdout + r.stderr).strip()


@needs_env
class ObserverRoleEnv(unittest.TestCase):
    """TK-IDN-012: the observer uses a dedicated read-only login role, never service_role."""

    @classmethod
    def setUpClass(cls):
        cls.result = e1.prepare(SAMPLES / 'patched')

    @classmethod
    def tearDownClass(cls):
        if isinstance(cls.result, e1.Ready):
            e1.destroy(cls.result.env)

    def setUp(self):
        self.assertIsInstance(self.result, e1.Ready, self.result)
        self.env = self.result.env
        self.role, self.password = self.env.observer['role'], self.env.observer['password']

    def query(self, sql):
        return psql_as(self.env, self.role, self.password, sql)

    def test_profile_records_the_observer_grants(self):
        self.assertEqual(self.result.profile['observer'],
                         {'role': 'maz_observer', 'select_on': ['public.documents'], 'bypassrls': True})

    def test_observer_reads_every_row_of_the_judged_table(self):
        self.assertEqual(self.query('select count(*) from public.documents'), (True, str(len(SEED_MARKERS))))

    def test_wrong_password_is_refused(self):
        ok, out = psql_as(self.env, self.role, 'not-the-password', 'select 1')
        self.assertFalse(ok, out)

    def test_observer_cannot_read_other_tables(self):
        for table in ('public.memberships', 'public.tenants', 'auth.users'):
            with self.subTest(table=table):
                ok, out = self.query(f'select count(*) from {table}')
                self.assertFalse(ok, out)
                self.assertIn('permission denied', out)

    # TK-IDN-012
    def test_observer_cannot_write(self):
        statements = [
            "insert into public.documents (tenant_id, owner_id, title, body) select tenant_id, owner_id, 'X', 'x' "
            "from public.documents limit 1",
            "update public.documents set body = 'x'",
            'delete from public.documents',
        ]
        for sql in statements:
            with self.subTest(sql=sql.split()[0]):
                ok, out = self.query(sql)
                self.assertFalse(ok, out)
                self.assertIn('permission denied', out)

    def test_observer_cannot_lock_rows_or_the_table(self):
        # TK-IDN-010: the role holds SELECT only, and every lock beyond the one a plain read takes needs more.
        row_locks = [f'select title from public.documents {clause}'
                     for clause in ('for update', 'for no key update', 'for share', 'for key share')]
        table_locks = [f'begin; lock table public.documents in {mode} mode; commit'
                       for mode in ('row share', 'row exclusive', 'share update exclusive', 'share',
                                    'share row exclusive', 'exclusive', 'access exclusive')]
        for sql in row_locks + table_locks:
            with self.subTest(sql=sql):
                ok, out = self.query(sql)
                self.assertFalse(ok, out)
                self.assertIn('permission denied', out)

    def locks_on_documents(self):
        """Locks on the judged table that Postgres lists right now, read by the provisioning identity."""
        return sorted(e1._psql(self.env, "select l.mode || ' ' || l.granted from pg_locks l join pg_class c "
                                         "on c.oid = l.relation where c.oid = 'public.documents'::regclass "
                                         "and l.pid <> pg_backend_pid();").splitlines())

    def test_an_observation_leaves_no_lock_on_the_judged_table(self):
        # TK-IDN-010: the lock state of the data under test is the same before and after the template's read.
        from toolkit import observer
        before = self.locks_on_documents()
        state = observer.document_row_state(self.env, 'MARK-A-ALICE-PRIVATE')
        self.assertTrue(state['resource_exists'], state)
        self.assertEqual(self.locks_on_documents(), before)
        self.assertEqual(before, [])

    # TK-IDN-004, TK-ARC-003: the observer cannot assume provisioning privileges.
    def test_observer_is_not_privileged_and_cannot_become_service_role(self):
        ok, out = self.query("select rolsuper, rolcreaterole, rolcreatedb from pg_roles where rolname = current_user")
        self.assertEqual((ok, out), (True, 'f|f|f'))
        for role in ('service_role', 'postgres', 'authenticated'):
            with self.subTest(role=role):
                ok, out = self.query(f'set role {role}')
                self.assertFalse(ok, out)



@needs_env
class ObserverDigestEnv(unittest.TestCase):
    """#111, TK-DYN-002, TK-IDN-009, on a real database: the side-effect digest of document-row-state-v1 changes for
    every change to the table, including those the earlier string concatenation could not see. Each change is made as
    the provisioning identity, the identity the project's migrations run as."""

    @classmethod
    def setUpClass(cls):
        cls.result = e1.prepare(SAMPLES / 'patched')

    @classmethod
    def tearDownClass(cls):
        if isinstance(cls.result, e1.Ready):
            e1.destroy(cls.result.env)

    def setUp(self):
        self.assertIsInstance(self.result, e1.Ready, self.result)
        self.env = self.result.env

    def digest(self):
        from toolkit import observer
        return observer.document_row_state(self.env, 'MARK-A-ALICE-PRIVATE')['table_digest']

    def assert_seen(self, change):
        before = self.digest()
        e1._psql(self.env, change)
        self.assertNotEqual(self.digest(), before, change)

    def test_a_change_to_a_row_with_a_null_column_is_seen(self):
        e1._psql(self.env, "alter table public.documents alter column body drop not null; "
                           "update public.documents set body = null where title = 'MARK-A-ALICE-SHARED';")
        self.assert_seen("update public.documents set owner_id = (select owner_id from public.documents "
                         "where title = 'MARK-B-CAROL-PRIVATE'), shared = not shared where title = 'MARK-A-ALICE-SHARED';")

    def test_text_moved_from_one_column_to_the_next_is_seen(self):
        self.assert_seen("update public.documents set title = title || left(body, 1), body = substr(body, 2) "
                         "where title = 'MARK-B-CAROL-PRIVATE';")

    def test_an_operator_the_project_defines_does_not_hide_a_change(self):
        e1._psql(self.env, "create function public.maz_shadow(text, uuid) returns text language sql immutable "
                           "as 'select $1'; create operator public.|| (leftarg = text, rightarg = uuid, "
                           "function = public.maz_shadow);")
        self.assert_seen("update public.documents set owner_id = (select owner_id from public.documents "
                         "where title = 'MARK-B-CAROL-PRIVATE') where title = 'MARK-A-ALICE-SHARED-TO-B';")

class ResetWithoutRecovery(unittest.TestCase):
    """復原方式: a recipe that declares no reset is never reset (nothing is touched)."""

    def test_reset_refuses_when_the_recipe_declares_none(self):
        recipe = full_recipe()
        recipe['snapshot_reset']['reset_scope'] = 'none'
        env = e1.Environment(Path('.'), 'maz-never-started', recipe, cli='/nonexistent/supabase')
        result = e1.reset(env)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'snapshot_reset'))
        self.assertIn('no reset', result.reason)


class DeploymentInformation(unittest.TestCase):
    """〈定義：必要輸入〉 部署資訊 (TK-SCP-002): the names of the environment variables and the test substitutes are
    stated in the recipe, and what they say about the stack becomes a known difference."""

    def blocked(self, change):
        recipe = full_recipe()
        change(recipe)
        with tempfile.TemporaryDirectory() as d:
            write_recipe(d, recipe)
            return e1.prepare(Path(d))

    def test_each_part_is_required_even_when_there_is_nothing_to_list(self):
        for part in ('environment_variables', 'test_substitutes'):
            with self.subTest(part=part):
                result = self.blocked(lambda r: r['deployment'].pop(part))
                self.assertEqual((type(result), result.step), (e1.Blocked, 'recipe'))
                self.assertIn(f'deployment.{part}', result.reason)
        result = self.blocked(lambda r: r.pop('deployment'))
        self.assertEqual(result.step, 'recipe')
        self.assertIn('deployment', result.reason)

    def test_an_environment_variable_is_a_name_never_a_value(self):
        for value in (['API_KEY=sk-live-123'], ['STRIPE KEY'], ['sk-live-123'], [''], [7], 'API_KEY', None):
            with self.subTest(value=value):
                result = self.blocked(lambda r: r['deployment'].update(environment_variables=value))
                self.assertEqual((type(result), result.step), (e1.Blocked, 'recipe'))
                self.assertIn('names only', result.reason)
                self.assertNotIn('sk-live-123', result.reason + result.detail)  # nothing that looks like a value is echoed

    def test_names_and_substitutes_in_shape_are_accepted(self):
        result = self.blocked(lambda r: r['deployment'].update(
            environment_variables=['NEXT_PUBLIC_SUPABASE_URL', 'STRIPE_SECRET_KEY'],
            test_substitutes=[{'service': 'stripe', 'substitute': 'stripe-mock'}]))
        self.assertNotEqual(result.step, 'recipe')  # it stops later, at the source check

    def test_a_substitute_names_its_service_and_what_replaces_it(self):
        for value in (['stripe-mock'], [{'service': 'stripe'}], [{'service': 'stripe', 'substitute': ''}], 'stripe-mock'):
            with self.subTest(value=value):
                result = self.blocked(lambda r: r['deployment'].update(test_substitutes=value))
                self.assertEqual((type(result), result.step), (e1.Blocked, 'recipe'))
                self.assertIn('test_substitutes', result.reason)

    def test_what_is_declared_becomes_a_known_difference(self):
        recipe = full_recipe()
        self.assertEqual(e1.deployment_differences(recipe), [])
        recipe['deployment'] = {'environment_variables': ['STRIPE_SECRET_KEY'],
                                'test_substitutes': [{'service': 'stripe', 'substitute': 'stripe-mock'}]}
        differences = e1.deployment_differences(recipe)
        self.assertEqual(len(differences), 2)
        self.assertIn('STRIPE_SECRET_KEY', differences[0])
        self.assertIn('not set in this stack', differences[0])
        self.assertIn('stripe-mock', differences[1])
        self.assertIn('not verified', differences[1])

    def test_the_samples_state_that_they_need_none(self):
        for version in SAMPLE_VERSIONS:
            with self.subTest(version=version):
                recipe, blocked = e1.load_recipe(SAMPLES / version)
                self.assertIsNone(blocked)
                self.assertEqual(recipe['deployment'], {'environment_variables': [], 'test_substitutes': []})


class TheBuildLeavesTheSecurityControlsAlone(unittest.TestCase):
    """TK-ENV-005, 〈定義：認證與登入方式〉: a whole preparation, with every command and every SQL statement it sends
    recorded instead of run. It logs in only the identities whose login is automated, puts nothing in the place
    of the others, and changes no security control to get the stack running."""

    MARKERS = ['MARK-A-ALICE-PRIVATE', 'MARK-A-ALICE-SHARED', 'MARK-A-ALICE-SHARED-TO-B', 'MARK-B-CAROL-PRIVATE', 'MARK-A-DAVE-PRIVATE',
               'MARK-A-ERIN-PRIVATE']
    # What a build may never send: anything that weakens or rewrites the application's own access control.
    FORBIDDEN = (r'disable\s+row\s+level', r'no\s+force\s+row\s+level', r'\b(create|alter|drop)\s+policy',
                 r'\balter\s+table', r'\bdrop\s+table', r'\btruncate\b', r'\bdelete\s+from\b',
                 r'\bgrant\b[^;]*\bto\s+(anon|authenticated|public|service_role)\b', r'\brevoke\b',
                 r'\balter\s+role', r'\bset\s+(session\s+)?role\b', r'security\s+definer', r'\bmfa\b', r'auth\.config',
                 r'\binsert\s+into\b')

    def prepare(self, recipe_change=None):
        from unittest import mock
        ACommandThatDoesNotComplete.setUp(self)
        src = failing_copy(self.tmp.name, recipe_change=recipe_change)
        self.before = {p.relative_to(src).as_posix(): p.read_bytes() for p in src.rglob('*') if p.is_file()}
        self.sql, self.logins = [], []

        def psql(env, sql):
            self.sql.append(sql)
            if 'pg_extension' in sql:
                return 'pgcrypto\n'
            if 'select title from public.documents' in sql:
                return '\n'.join(self.MARKERS) + '\n'
            if 'update auth.users' in sql:
                return 'a' * 48 + '\nUPDATE 1\n'
            return '1\n'

        def http(method, url, headers=None, body=None, timeout=15):
            if 'grant_type=password' in url:
                self.logins.append(body['email'])
            if '/auth/v1/token' in url:
                return 200, {'access_token': 'access', 'refresh_token': 'refresh'}
            if 'title=eq.' in url:
                return 200, [{'title': url.split('title=eq.', 1)[1]}]
            return 200, {}

        def answer(cmd):
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "anon"}', ''
            if cmd[:3] == ['docker', 'inspect', '-f']:
                return 0, json.dumps({'maz_e1_maz-failure-sample': {'IPAddress': '172.18.0.2'}}), ''
            if cmd[1:2] == ['--version']:
                return 0, '2.122.0\n', ''
            return ACommandThatDoesNotComplete.inspected(self, cmd) or (0, '', '')
        ACommandThatDoesNotComplete.run_commands(self, answer)
        with mock.patch.object(e1, '_psql', answering_judged(psql)), mock.patch.object(e1, '_http', http):
            result = e1.prepare(src, matrix={**self.matrix, 'services': {}})
        self.after = {p.relative_to(src).as_posix(): p.read_bytes() for p in src.rglob('*') if p.is_file()}
        self.assertIsInstance(result, e1.Ready, result)
        return result

    def test_no_statement_of_the_build_touches_the_applications_access_control(self):
        import re
        self.prepare()
        self.assertTrue(self.sql)
        for sql in self.sql:
            for pattern in self.FORBIDDEN:
                with self.subTest(pattern=pattern):
                    self.assertIsNone(re.search(pattern, sql, re.I), sql)
        # What it does write: the observer's own role, and the password of each test account, nothing else.
        writes = [sql for sql in self.sql if re.search(r'\b(update|create|drop|grant)\b', sql, re.I)]
        for sql in writes:
            self.assertTrue('maz_observer' in sql or re.fullmatch(
                r"with fresh as materialized \(select encode\(extensions\.gen_random_bytes\(24\), 'hex'\) as pw\) "
                r"update auth\.users set encrypted_password = extensions\.crypt\(fresh\.pw, extensions\.gen_salt\('bf'\)\) "
                r"from fresh where email = '[^']+@[^']+\.test' returning fresh\.pw;", sql.strip()), sql)

    def test_the_build_runs_only_its_own_commands_and_edits_no_file_of_the_project(self):
        self.prepare()
        allowed = {('fake-supabase', 'start'), ('fake-supabase', 'status'), ('fake-supabase', '--version'),
                   ('docker', 'network'), ('docker', 'inspect'), ('docker', 'ps'), ('docker', 'image'),
                   ('docker', 'version'), ('docker', 'update')}
        for cmd in self.commands:
            self.assertIn((Path(cmd[0]).name, cmd[1]), allowed, cmd)
        # TK-SBX-003: the one thing changed on the containers is their resource limits, never a control
        for cmd in (c for c in self.commands if c[:2] == ['docker', 'update']):
            self.assertEqual({a for a in cmd if a.startswith('--')}, {'--cpus', '--memory', '--memory-swap', '--pids-limit'})
        self.assertEqual(self.after, self.before)  # config.toml, the migrations and the seed are byte for byte the same
        self.assertIn('supabase/config.toml', self.before)

    def test_an_identity_that_needs_a_person_to_log_in_is_blocked_and_nothing_stands_in_for_it(self):
        def needs_sso(r):
            next(i for i in r['auth']['identities'] if i['name'] == 'same_tenant_non_owner')['login'] = 'sso'
        result = self.prepare(needs_sso)
        self.assertNotIn('same_tenant_non_owner', result.env.tokens)
        self.assertEqual(sorted(result.env.tokens), ['former_member_owner', 'multi_tenant_owner', 'other_tenant_user', 'owner'])
        self.assertNotIn('bob@tenant-a.test', self.logins)
        self.assertFalse([sql for sql in self.sql if 'bob@tenant-a.test' in sql])  # its password is not reset either
        identity = result.profile['identities']['same_tenant_non_owner']
        self.assertEqual(identity['login'], 'blocked')
        self.assertIn("'sso'", identity['reason'])
        self.assertEqual(result.profile['identities']['owner']['login'], 'ok')
        self.assertIsNone(e1.relogin(result.env, 'same_tenant_non_owner'))
        self.assertNotIn('same_tenant_non_owner', result.env.tokens)

    def test_every_way_of_logging_in_but_the_password_is_left_to_a_person(self):
        for login in ('sso', 'oauth', 'mfa', 'manual', 'magic-link', 'PASSWORD'):
            with self.subTest(login=login):
                self.assertIn('not automated', e1.login_problem({'name': 'x', 'email': 'x@t.test', 'login': login}))
        self.assertIsNone(e1.login_problem({'name': 'x', 'email': 'x@t.test', 'login': 'password'}))
        self.assertIsNone(e1.login_problem({'name': 'anonymous'}))

    def test_an_identity_that_does_not_state_its_login_blocks_auth_when_the_recipe_is_read(self):
        recipe = full_recipe()
        recipe['auth']['identities'] = [{'name': 'owner', 'email': 'alice@tenant-a.test'}]
        with tempfile.TemporaryDirectory() as d:
            write_recipe(d, recipe)
            result = e1.prepare(Path(d))
        self.assertEqual((type(result), result.step), (e1.Blocked, 'auth'))
        self.assertIn('owner', result.reason)
        self.assertIn('not guessed', result.reason)

    def test_the_tokens_hold_secrets_only_and_the_session_lifetime_is_kept_apart(self):
        # TK-SEC-009, TK-IDN-005: everything in env.tokens is a credential, so it can be checked as one.
        result = self.prepare()
        self.assertEqual(sorted(result.env.tokens), ['former_member_owner', 'multi_tenant_owner', 'other_tenant_user', 'owner',
                                                     'same_tenant_non_owner'])
        for name, tokens in result.env.tokens.items():
            self.assertEqual(sorted(tokens), ['access_token', 'refresh_token'], name)
            self.assertTrue(all(isinstance(v, str) for v in tokens.values()), name)
        self.assertEqual(sorted(result.env.session_lifetimes), sorted(result.env.tokens))
        # That no token is in the profile is checked on the real stack, where tokens are not the words of this fake.

    def test_the_profile_says_which_production_authentication_risks_were_not_verified(self):
        result = self.prepare()
        text = ' '.join(result.profile['known_differences'])
        for word in ('SSO', 'OAuth', 'multi-factor', 'third-party identities', 'TK-ENV-005'):
            self.assertIn(word, text)


class WhatAPreparationAttempted(unittest.TestCase):
    """〈定義：環境建置的量測〉 (TK-ENV-006): build, initialization, test data, authentication per identity, health
    and recovery are counted each on their own; a part that was not reached has no attempt."""

    ONE, FAILED, NONE = ({'attempts': 1, 'successes': 1}, {'attempts': 1, 'successes': 0},
                         {'attempts': 0, 'successes': 0})
    prepare = TheBuildLeavesTheSecurityControlsAlone.prepare
    MARKERS = TheBuildLeavesTheSecurityControlsAlone.MARKERS

    def test_a_preparation_that_succeeds_counts_each_part_once_and_each_identity_on_its_own(self):
        measure = self.prepare().env.measure
        self.assertEqual({part: measure[part] for part in ('build', 'initialization', 'test_data', 'health')},
                         dict.fromkeys(('build', 'initialization', 'test_data', 'health'), self.ONE))
        self.assertEqual(measure['authentication'], dict.fromkeys(('owner', 'same_tenant_non_owner', 'other_tenant_user', 'former_member_owner',
                                                                  'multi_tenant_owner'),
                                                                  self.ONE))
        self.assertEqual(measure['recovery'], self.NONE)  # no reset was asked for

    def test_an_identity_the_toolkit_does_not_log_in_has_no_authentication_count(self):
        def needs_sso(r):
            next(i for i in r['auth']['identities'] if i['name'] == 'same_tenant_non_owner')['login'] = 'sso'
        self.assertEqual(sorted(self.prepare(needs_sso).env.measure['authentication']),
                         ['former_member_owner', 'multi_tenant_owner', 'other_tenant_user', 'owner'])

    def test_a_new_session_after_a_fault_is_another_attempt_of_that_identity_only(self):
        from unittest import mock
        result = self.prepare()
        with mock.patch.object(e1, '_psql', lambda env, sql: 'a' * 48 + '\nUPDATE 1\n'), \
                mock.patch.object(e1, '_http', lambda *a, **k: (200, {'access_token': 'a', 'refresh_token': 'r'})):
            self.assertIsNone(e1.relogin(result.env, 'owner'))
        with mock.patch.object(e1, '_psql', lambda env, sql: ''):  # the account is gone
            self.assertIsInstance(e1.relogin(result.env, 'owner'), e1.Blocked)
        auth = result.env.measure['authentication']
        self.assertEqual(auth['owner'], {'attempts': 3, 'successes': 2})
        self.assertEqual(auth['other_tenant_user'], self.ONE)

    def blocked_measure(self, recipe_change=None, file_change=None, psql=None, http=None):
        from unittest import mock
        ACommandThatDoesNotComplete.setUp(self)
        src = failing_copy(self.tmp.name, recipe_change=recipe_change, file_change=file_change)

        def answer(cmd):
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "anon"}', ''
            if cmd[:3] == ['docker', 'inspect', '-f']:
                return 0, json.dumps({'maz_e1_maz-failure-sample': {'IPAddress': '172.18.0.2'}}), ''
            return ACommandThatDoesNotComplete.inspected(self, cmd) or (0, '', '')
        ACommandThatDoesNotComplete.run_commands(self, answer)
        with mock.patch.object(e1, '_psql', answering_judged(psql or (lambda env, sql: 'pgcrypto\n'))), \
                mock.patch.object(e1, '_http', http or (lambda *a, **k: (500, None))):
            result = e1.prepare(src, matrix={**self.matrix, 'services': {}})
        self.assertIsInstance(result, e1.Blocked, result)
        return result

    def test_a_recipe_that_cannot_be_used_attempted_nothing(self):
        result = self.blocked_measure(lambda r: r.pop('health'))
        self.assertEqual(result.step, 'recipe')
        self.assertIsNone(result.measure)

    def test_blocked_at_the_build_the_later_parts_were_not_attempted(self):
        result = self.blocked_measure(lambda r: r['source_build'].update(tools=['no-such-tool']))
        self.assertEqual(result.step, 'source_build')
        self.assertEqual(result.measure['build'], self.FAILED)
        for part in ('initialization', 'test_data', 'health', 'recovery'):
            self.assertEqual(result.measure[part], self.NONE, part)
        self.assertEqual(set(map(str, result.measure['authentication'].values())), {str(self.NONE)})

    def test_blocked_at_the_initialization(self):
        result = self.blocked_measure(lambda r: r['service_init'].update(migrations=['not-on-disk.sql']))
        self.assertEqual(result.step, 'service_init')
        self.assertEqual((result.measure['build'], result.measure['initialization'], result.measure['test_data']),
                         (self.ONE, self.FAILED, self.NONE))

    def test_blocked_at_the_test_data(self):
        result = self.blocked_measure()  # no seeded marker is found
        self.assertEqual(result.step, 'test_data')
        self.assertEqual((result.measure['initialization'], result.measure['test_data'], result.measure['health']),
                         (self.ONE, self.FAILED, self.NONE))

    def test_blocked_at_the_authentication_of_one_identity(self):
        def psql(env, sql):
            if 'select title from public.documents' in sql:
                return '\n'.join(self.MARKERS) + '\n'
            if 'update auth.users' in sql:
                return '' if 'bob@' in sql else 'a' * 48 + '\nUPDATE 1\n'  # bob's account is missing
            return 'pgcrypto\n' if 'pg_extension' in sql else '1\n'
        result = self.blocked_measure(psql=psql, http=lambda *a, **k: (200, {'access_token': 'a', 'refresh_token': 'r'}))
        self.assertEqual(result.step, 'auth')
        auth = result.measure['authentication']
        self.assertEqual((auth['owner'], auth['same_tenant_non_owner'], auth['other_tenant_user']),
                         (self.ONE, self.FAILED, self.NONE))
        self.assertEqual((result.measure['test_data'], result.measure['health']), (self.ONE, self.NONE))


class CredentialProvisioning(unittest.TestCase):
    """TK-IDN-005. Never echo provisioning output or credentials on failure."""

    def test_only_one_valid_password_result_can_reach_login(self):
        from unittest.mock import patch
        password = 'a' * 48
        for reply in ('', 'UPDATE 0', 'invalid\nUPDATE 1', password + '\nUPDATE 2',
                      password + '\nUPDATE 1\nextra', e1._CommandFailed(password)):
            with patch.object(e1, '_psql', side_effect=[reply]), patch.object(e1, '_login') as login:
                with self.assertRaises(e1._Stop) as caught:
                    e1._open_session(None, 'owner', 'owner@example.test')
                login.assert_not_called()
                self.assertNotIn(password, str(caught.exception.blocked))

    def test_a_login_error_cannot_echo_the_password(self):
        from unittest.mock import patch
        env = e1.Environment(None, 'test', {}, 'cli')
        with patch.object(e1, '_http', return_value=(400, {'error': 'synthetic-password'})):
            with self.assertRaises(e1._Stop) as caught:
                e1._login(env, 'owner', 'owner@example.test', 'synthetic-password')
            self.assertNotIn('synthetic-password', str(caught.exception.blocked))


class TestDataMustBeSynthetic(unittest.TestCase):
    """TK-SBX-011, TK-SBX-012: when the recipe is read, its test data needs the statement that it is synthetic,
    accounts in the reserved domains and a seed file inside the source under test; otherwise test_data is
    blocked and nothing is started (no command is run)."""

    def read(self, change):
        from unittest import mock
        recipe = full_recipe()
        change(recipe)
        with tempfile.TemporaryDirectory() as d, mock.patch('subprocess.run') as run_command:
            write_recipe(d, recipe)
            result = e1.prepare(Path(d))
            self.assertEqual(run_command.call_count, 0 if result.step in ('recipe', 'test_data') else run_command.call_count)
        self.assertIsInstance(result, e1.Blocked)
        return result

    def assert_test_data_blocked(self, change, word):
        result = self.read(change)
        self.assertEqual(result.step, 'test_data', result)
        self.assertIn(word, result.reason)
        return result

    def assert_test_data_accepted(self, change):
        self.assertNotIn(self.read(change).step, ('recipe', 'test_data'))  # it stops later, at the source check

    def test_a_complete_statement_reserved_accounts_and_a_seed_inside_the_source_are_accepted(self):
        self.assert_test_data_accepted(lambda r: r['test_data'].update(accounts=['alice@tenant-a.test']))

    def test_a_recipe_without_the_statement_is_incomplete(self):
        result = self.read(lambda r: r['test_data'].pop('synthetic_statement'))
        self.assertEqual(result.step, 'recipe')
        self.assertIn('test_data.synthetic_statement', result.reason)

    def test_each_field_of_the_statement_is_required(self):
        for field in ('method', 'confirmed_by', 'confirmed_at'):  # 產生方式、確認者、確認時間
            for value in (None, '', '   ', 7):
                with self.subTest(field=field, value=value):
                    def change(r, field=field, value=value):
                        if value is None:
                            del r['test_data']['synthetic_statement'][field]
                        else:
                            r['test_data']['synthetic_statement'][field] = value
                    self.assertIn(field, self.assert_test_data_blocked(change, 'synthetic_statement lacks').reason)

    def test_a_statement_that_is_no_object_blocks(self):
        for value in ('synthetic', ['method'], None):
            with self.subTest(value=value):
                self.assert_test_data_blocked(lambda r: r['test_data'].update(synthetic_statement=value), 'synthetic_statement')

    def test_every_class_of_reserved_domain_is_accepted(self):
        for account in ('a@tenant.test', 'a@corp.example', 'a@x.invalid', 'a@dev.localhost', 'a@example.com',
                        'a@example.net', 'a@example.org', 'a@mail.example.com', 'a@a.b.example.net',
                        'a@sub.example.org', 'A@TENANT.TEST'):
            with self.subTest(account=account):
                self.assert_test_data_accepted(lambda r: r['test_data'].update(accounts=[account]))

    def test_an_account_outside_the_reserved_domains_blocks(self):
        for account in ('alice@gmail.com', 'a@example.com.evil.io', 'a@notexample.com', 'a@test.io', 'a@examplecom',
                        'a@company.co'):
            with self.subTest(account=account):
                result = self.assert_test_data_blocked(lambda r: r['test_data'].update(accounts=[account]),
                                                       'outside the reserved domains')
                self.assertIn(account, result.reason)

    def test_the_email_of_an_identity_is_checked_like_an_account(self):
        self.assert_test_data_blocked(
            lambda r: r['auth'].update(identities=[{'name': 'owner', 'email': 'alice@gmail.com', 'login': 'password'}]),
            'outside the reserved domains')

    EXCEPTION = {'account': 'billing@partner.io', 'reason': 'the payment sandbox only mails real domains',
                 'confirmed_by': 'app-owner', 'confirmed_at': '2026-11-04T00:00:00Z'}

    def test_a_domain_exception_exempts_the_account_it_names_and_no_other(self):
        self.assert_test_data_accepted(lambda r: r['test_data'].update(
            accounts=['billing@partner.io', 'a@tenant.test'], domain_exceptions=[self.EXCEPTION]))
        result = self.assert_test_data_blocked(lambda r: r['test_data'].update(
            accounts=['billing@partner.io', 'ops@partner.io'], domain_exceptions=[self.EXCEPTION]),
            'outside the reserved domains')
        self.assertIn('ops@partner.io', result.reason)
        self.assertNotIn('billing@partner.io', result.reason)

    def test_an_incomplete_domain_exception_exempts_nothing(self):
        for field in ('account', 'reason', 'confirmed_by', 'confirmed_at'):
            with self.subTest(field=field):
                exception = {k: v for k, v in self.EXCEPTION.items() if k != field}
                result = self.assert_test_data_blocked(lambda r: r['test_data'].update(
                    accounts=['billing@partner.io'], domain_exceptions=[exception]), 'domain_exceptions[0] lacks')
                self.assertIn(field, result.reason)
        self.assert_test_data_blocked(lambda r: r['test_data'].update(domain_exceptions='billing@partner.io'),
                                      'domain_exceptions must be a list')

    def test_a_seed_file_outside_the_source_blocks_and_no_exception_waives_it(self):
        for seed in ('../seed.sql', '/etc/passwd', 'supabase/../../seed.sql', '', '.'):
            with self.subTest(seed=seed):
                self.assert_test_data_blocked(lambda r: r['test_data'].update(seed=seed), 'not inside the source')
        self.assert_test_data_blocked(lambda r: r['test_data'].update(
            seed='../seed.sql', accounts=['billing@partner.io'], domain_exceptions=[self.EXCEPTION]),
            'does not waive')

    def test_a_seed_file_that_is_a_link_out_of_the_source_blocks(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            (Path(outside) / 'seed.sql').write_text('select 1;', encoding='utf-8')
            (Path(d) / 'supabase').mkdir()
            try:
                (Path(d) / 'supabase' / 'seed.sql').symlink_to(Path(outside) / 'seed.sql')
            except OSError:
                self.skipTest('symbolic links are not available here')
            write_recipe(d, full_recipe())
            result = e1.prepare(Path(d))
        self.assertEqual((type(result), result.step), (e1.Blocked, 'test_data'))
        self.assertIn('not inside the source', result.reason)

    def test_the_samples_state_that_their_data_is_synthetic(self):
        for version in SAMPLE_VERSIONS:
            with self.subTest(version=version):
                recipe, blocked = e1.load_recipe(SAMPLES / version)
                self.assertIsNone(blocked)
                self.assertEqual(sorted(recipe['test_data']['synthetic_statement']), ['confirmed_at', 'confirmed_by', 'method'])
                self.assertNotIn('domain_exceptions', recipe['test_data'])


class RecipeValuesInDatabaseCommands(unittest.TestCase):
    """〈定義：建置配方最低內容〉 資料庫命令中的配方值 (TK-ENV-004): a table name or email of the recipe that is
    not a plain one blocks its step when the recipe is read, before anything is started."""

    def blocked(self, change):
        recipe = full_recipe()
        change(recipe)
        with tempfile.TemporaryDirectory() as d:
            write_recipe(d, recipe)
            result = e1.prepare(Path(d))
        self.assertIsInstance(result, e1.Blocked)
        return result

    def test_a_related_resource_that_is_no_plain_table_name_blocks_test_data(self):
        for value in (['memberships; drop table public.documents'], ['public.memberships'], ['a b'], [''], [7],
                      'memberships'):
            with self.subTest(value=value):
                result = self.blocked(lambda r: r['test_data'].update(related_resources=value))
                self.assertEqual(result.step, 'test_data')
                self.assertIn('related_resources', result.reason)

    def test_an_observer_table_that_is_no_plain_table_name_blocks_auth(self):
        for value in (['public.documents to public; --'], ['a.b.c'], ['"documents"'], 'public.documents'):
            with self.subTest(value=value):
                result = self.blocked(lambda r: r.update(observer={'select_on': value}))
                self.assertEqual(result.step, 'auth')
                self.assertIn('observer.select_on', result.reason)

    def test_an_identity_email_with_a_quote_or_a_space_blocks_auth(self):
        for email in ("alice@tenant-a.test' or '1'='1", 'alice @tenant-a.test', 'alice', 7):
            with self.subTest(email=email):
                result = self.blocked(lambda r: r['auth'].update(identities=[{'name': 'owner', 'email': email}]))
                self.assertEqual(result.step, 'auth')
                self.assertIn('email', result.reason)

    def test_identities_that_are_not_named_objects_block_auth(self):
        for value in ('x', ['owner'], [{'email': 'alice@tenant-a.test'}]):
            with self.subTest(value=value):
                result = self.blocked(lambda r: r['auth'].update(identities=value))
                self.assertEqual(result.step, 'auth')
                self.assertIn('identities', result.reason)

    def test_the_project_id_of_every_sample_is_one_the_cli_keeps_whole(self):
        # The pinned Supabase CLI cuts a project id to 40 characters in the container names; the image guard checks the
        # whole id, so a longer one never starts (uncovered-candidate's did not, #234).
        import tomllib
        for version in SAMPLE_VERSIONS + ('uncovered-candidate',):
            with self.subTest(version=version):
                config = tomllib.loads((SAMPLES / version / 'supabase' / 'config.toml').read_text(encoding='utf-8'))
                self.assertLessEqual(len(config['project_id']), 40, config['project_id'])

    # TK-ENV-004
    def test_the_recipes_of_the_samples_are_accepted(self):
        for version in SAMPLE_VERSIONS:
            with self.subTest(version=version):
                recipe, blocked = e1.load_recipe(SAMPLES / version)
                self.assertEqual(recipe['sample'], f'object-authz/{version}')
                self.assertEqual(recipe['source_build']['source_digest'], e1.source_digest(SAMPLES / version))
                self.assertIsNone(blocked)
                self.assertTrue(recipe['observer']['select_on'])
                self.assertTrue(recipe['test_data']['related_resources'])


class ACommandThatDoesNotComplete(unittest.TestCase):
    """TK-ENV-004 失敗時處理, TK-SBX-010, TK-ENV-003: a database or container command that fails, times out or
    cannot be started blocks its step; a failed reset isolates the environment; an interrupt stops the stack.
    The commands are replaced at subprocess.run, so no Docker is needed."""

    def setUp(self):
        import hashlib
        from unittest import mock
        self.mock = mock
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        bin_path = Path(self.tmp.name) / 'fake-supabase'
        bin_path.write_bytes(b'#!/bin/sh\n')
        self.matrix = {'tools': {'supabase-cli': {'version': '2.122.0',
                                                  'binary_sha256': hashlib.sha256(bin_path.read_bytes()).hexdigest()}}}
        patcher = mock.patch.dict(os.environ, {'MAZ_SUPABASE_BIN': str(bin_path)})
        patcher.start()
        self.addCleanup(patcher.stop)
        # These command simulations describe one container; image verification has its own tests.
        for check in ('_service_images', '_running_services'):
            patcher = mock.patch.object(e1, check, return_value={})
            patcher.start()
            self.addCleanup(patcher.stop)
        guard = mock.patch('toolkit.image_guard.guard')
        guard.start().return_value.__enter__.return_value.denied = False
        self.addCleanup(guard.stop)
        self.commands = []
        self.command_envs = []  # the environment each command was run with
        self.relays = []  # no real port in a fast test: (port, inner port) of each relay asked for

        def relay(port, lookup, inner):
            self.relays.append((port, inner))
            return mock.Mock(port=port, inner_port=inner)
        patcher = mock.patch('toolkit.forward.Relay', side_effect=relay)
        patcher.start()
        self.addCleanup(patcher.stop)

    def inspected(self, cmd, **changes):
        """Answers for the commands that read the stack's isolation; None for any other command."""
        network, containers = isolated_stack('maz-failure-sample', **changes)
        if cmd[:2] == ['docker', 'ps']:
            return 0, 'supabase_db_maz-failure-sample\timage\t\n', ''
        if cmd[:3] == ['docker', 'network', 'inspect']:
            return 0, json.dumps([network]), ''
        if cmd[:2] == ['docker', 'inspect'] and '-f' not in cmd:
            return 0, json.dumps(containers), ''
        return None

    def run_commands(self, answer):
        """Replace subprocess.run: `answer(argv)` returns (returncode, stdout, stderr) or raises."""
        import subprocess

        def fake(cmd, **kwargs):
            self.commands.append(list(cmd))
            self.command_envs.append(kwargs.get('env') or {})
            if 'psql' in cmd and 'pg_event_trigger' in (kwargs.get('input') or ''):
                return subprocess.CompletedProcess(cmd, 0, getattr(self, 'judged', judged_reply)(kwargs['input']), '')
            code, out, err = answer(cmd)
            if cmd[1:2] == ['status'] and code == 0:
                out = as_the_cli_says(out, kwargs.get('env'))
            return subprocess.CompletedProcess(cmd, code, out, err)
        patcher = self.mock.patch('subprocess.run', side_effect=fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stopped(self):
        return any(c[1:2] == ['stop'] for c in self.commands)

    def started_env(self):
        recipe = json.loads((SAMPLES / 'patched' / e1.RECIPE_FILE).read_text(encoding='utf-8'))
        return e1.Environment(SAMPLES / 'patched', 'maz-never-started', recipe, cli='/nonexistent/supabase')

    def test_a_failing_database_command_blocks_its_step_and_stops_the_stack(self):
        def answer(cmd):
            if 'psql' in cmd:
                return 1, '', 'ERROR:  relation "pg_extension" does not exist'
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "k"}', ''
            return self.inspected(cmd) or (0, '', '')
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('pg_extension', result.detail)
        self.assertTrue(self.stopped())

    def start_with(self, **changes):
        def answer(cmd):
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "k"}', ''
            return self.inspected(cmd, **changes) or (0, '', '')
        self.run_commands(answer)
        return e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)

    def test_the_network_is_created_internal_and_the_relays_stand_before_the_stack_starts(self):
        self.start_with()
        create = next(c for c in self.commands if c[:3] == ['docker', 'network', 'create'])
        self.assertIn('--internal', create)  # TK-SBX-004
        self.assertEqual(self.relays, [(54321, 8000), (54322, 5432)])
        self.assertLess(self.commands.index(create), next(i for i, c in enumerate(self.commands) if c[1:2] == ['start']))

    def test_a_started_stack_that_is_not_isolated_blocks_service_init_and_is_stopped(self):
        result = self.start_with(HostConfig={'Privileged': True})
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('not isolated', result.reason)
        self.assertIn('privileged', result.detail)
        self.assertTrue(self.stopped())

    def test_the_stack_containers_get_their_resource_limits_before_the_isolation_is_checked(self):
        self.start_with()
        update = next(c for c in self.commands if c[:2] == ['docker', 'update'])
        self.assertEqual(update[2:10], ['--cpus', '2', '--memory', '2048m', '--memory-swap', '2048m', '--pids-limit', '1024'])
        self.assertEqual(update[10:], ['supabase_db_maz-failure-sample'])
        inspect = next(i for i, c in enumerate(self.commands) if c[:3] == ['docker', 'network', 'inspect'])
        self.assertLess(self.commands.index(update), inspect)

    def test_limits_that_cannot_be_set_block_service_init_and_the_stack_is_stopped(self):
        def answer(cmd):
            if cmd[:2] == ['docker', 'update']:
                return 1, '', 'Error response from daemon: Cannot update container'
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "k"}', ''
            return self.inspected(cmd) or (0, '', '')
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('resource limits', result.reason)
        self.assertIn('Cannot update container', result.detail)
        self.assertTrue(self.stopped())

    def test_a_started_stack_without_its_limits_in_force_blocks_service_init(self):
        result = self.start_with(HostConfig={'Privileged': False, 'NanoCpus': 0, 'Memory': 0, 'PidsLimit': None})
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('resource limits not in force', result.detail)
        self.assertTrue(self.stopped())

    def cli_envs(self):
        """The environment of each Supabase CLI command run, by its subcommand."""
        cli = os.environ['MAZ_SUPABASE_BIN']
        return [(c[1], env) for c, env in zip(self.commands, self.command_envs) if c[0] == cli and c[1] != '--version']

    def test_every_cli_command_gets_the_same_stack_credentials_of_this_run(self):
        """〈定義：E1 隔離〉 堆疊憑證: one JWT secret and one secret key per run, given to start, status and stop
        alike (services too: _service_images is replaced here), never the CLI's defaults, never on a command line."""
        self.start_with()
        envs = self.cli_envs()
        self.assertTrue({'start', 'status', 'stop'} <= {name for name, _ in envs}, [name for name, _ in envs])
        given = {(env.get('SUPABASE_AUTH_JWT_SECRET'), env.get('SUPABASE_AUTH_SECRET_KEY')) for _, env in envs}
        self.assertEqual(len(given), 1, given)
        jwt_secret, secret_key = given.pop()
        self.assertRegex(jwt_secret, r'\A[0-9a-f]{64}\Z')
        self.assertRegex(secret_key, r'\Asb_secret_[A-Za-z0-9]{22}_[A-Za-z0-9]{8}\Z')
        self.assertNotEqual(jwt_secret, 'super-secret-jwt-token-with-at-least-32-characters-long')
        self.assertFalse(any(jwt_secret in arg or secret_key in arg for c in self.commands for arg in c))
        other = ACommandThatDoesNotComplete('setUp')
        other.setUp()
        other.start_with()
        self.assertNotIn(jwt_secret, {env.get('SUPABASE_AUTH_JWT_SECRET') for _, env in other.cli_envs()})

    def test_a_stack_that_does_not_use_the_credentials_of_this_run_blocks_service_init(self):
        """A project whose supabase/config.toml or env file sets auth.jwt_secret wins over this run's: the stack
        then keeps credentials others may know, and the status that says so is not repeated into the report."""
        default = 'super-secret-jwt-token-with-at-least-32-characters-long'

        def answer(cmd):
            if cmd[1:2] == ['status']:
                return 0, json.dumps({'API_URL': 'http://127.0.0.1:54321', 'ANON_KEY': 'k', 'JWT_SECRET': default}), ''
            return self.inspected(cmd) or (0, '', '')
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('does not use the jwt_secret made for this run', result.reason)
        self.assertNotIn(default, result.reason + str(result.detail))
        self.assertTrue(self.stopped())

    def test_cli_output_in_a_blocked_detail_carries_no_stack_credential(self):
        def answer(cmd):
            if cmd[1:2] == ['start']:
                return 1, '', ('Started supabase local development setup.\nSecret key: '
                               + self.command_envs[-1]['SUPABASE_AUTH_SECRET_KEY'] + '\nError: migration failed')
            return self.inspected(cmd) or (0, '', '')
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('Secret key: [stack credential]', result.detail)
        self.assertIn('migration failed', result.detail)
        self.assertNotIn('sb_secret_', result.detail)

    def test_what_the_observer_would_read_through_the_applications_sql_blocks_service_init(self):
        """〈定義：E1 隔離〉 判定所讀的資料庫物件, checked after start: here the documents table is a view."""
        def judged(sql):
            reply = json.loads(judged_reply(sql).splitlines()[-1])
            reply['relations'] = [[n, 'v' if n == 'public.documents' else 'r', 1, []] for n, *_ in reply['relations']]
            return 'SET\n' + json.dumps(reply) + '\n'
        self.judged = judged

        def answer(cmd):
            if 'psql' in cmd:
                return 0, 'pgcrypto\n', ''  # the extensions the recipe needs, checked just before
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "k"}', ''
            return self.inspected(cmd) or (0, '', '')
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('not only the stored rows', result.reason)
        self.assertIn("public.documents is not a plain table (relkind 'v')", result.detail)
        self.assertTrue(self.stopped())

    def test_isolation_that_cannot_be_inspected_blocks_service_init(self):
        def answer(cmd):
            if cmd[1:2] == ['status']:
                return 0, '{"API_URL": "http://127.0.0.1:54321", "ANON_KEY": "k"}', ''
            return 0, '', ''  # docker inspect prints nothing
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('isolation', result.reason)
        self.assertTrue(self.stopped())

    def test_a_port_that_cannot_be_listened_on_blocks_service_init_before_the_stack_starts(self):
        self.run_commands(lambda cmd: (0, '', ''))
        with self.mock.patch('toolkit.forward.Relay', side_effect=OSError(98, 'Address already in use')):
            result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('127.0.0.1:54321', result.reason)
        self.assertFalse(any(c[1:2] == ['start'] for c in self.commands))

    def test_a_command_that_times_out_blocks_its_step(self):
        import subprocess

        def answer(cmd):
            if cmd[1:2] == ['start']:
                raise subprocess.TimeoutExpired(cmd, 900)
            return 0, '', ''
        self.run_commands(answer)
        result = e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'service_init'))
        self.assertIn('TimeoutExpired', result.reason)
        self.assertTrue(self.stopped())

    def test_an_interrupt_while_starting_stops_the_stack_and_is_not_swallowed(self):
        def answer(cmd):
            if cmd[1:2] == ['start']:
                raise KeyboardInterrupt
            return 0, '', ''
        self.run_commands(answer)
        with self.assertRaises(KeyboardInterrupt):
            e1.prepare(failing_copy(self.tmp.name), matrix=self.matrix)
        self.assertTrue(self.stopped())

    def test_destroy_reports_nothing_left_when_docker_lists_nothing_of_the_stack(self):
        self.run_commands(lambda cmd: (0, 'supabase_db_another-project\nbridge\n', ''))
        env = self.started_env()
        self.assertEqual(e1.destroy(env), [])
        self.assertFalse(env.usable)
        self.assertTrue(self.stopped())

    def test_destroy_names_the_containers_volumes_and_network_still_listed(self):
        def answer(cmd):
            if cmd[1:2] == ['stop']:
                return 1, '', 'failed to stop'
            if cmd[:2] == ['docker', 'ps']:
                self.assertIn('-a', cmd)  # a stopped container is still there
                return 0, 'supabase_db_maz-never-started\nsupabase_db_other\nmaz_build_maz-never-started\nmaz_build_other\n', ''
            if cmd[:3] == ['docker', 'volume', 'ls']:
                return 0, 'supabase_db_maz-never-started\n', ''
            if cmd[:3] == ['docker', 'network', 'ls']:
                return 0, 'bridge\nmaz_e1_maz-never-started\n', ''
            return 0, '', ''
        self.run_commands(answer)
        left = e1.destroy(self.started_env())
        self.assertEqual(left[:4], ['container maz_build_maz-never-started',  # a build sandbox is part of the environment
                                    'container supabase_db_maz-never-started', 'volume supabase_db_maz-never-started',
                                    'network maz_e1_maz-never-started'])
        self.assertTrue(any('while stopping: fake-supabase stop: exit 1' in x or 'stop: exit 1' in x for x in left), left)

    def clearing(self, listed):
        """e1.clear() of the patched sample; `listed` gives what `docker ps -a` shows at each call."""
        shown = list(listed)

        def answer(cmd):
            if cmd[:2] == ['docker', 'ps']:
                return 0, shown.pop(0) if shown else '', ''
            return 0, '', ''
        self.run_commands(answer)
        return lambda: e1.clear(SAMPLES / 'patched', matrix=self.matrix)

    def test_clear_finds_nothing_left_and_runs_no_command_that_changes_anything(self):
        # 〈定義：續跑〉 續跑前的確認
        self.assertEqual(self.clearing([''])(), 'absent')
        self.assertTrue(all(c[1] in ('ps', 'volume', 'network') for c in self.commands), self.commands)
        self.assertFalse(self.stopped())

    def test_clear_removes_the_stack_and_the_build_sandbox_an_earlier_run_left_and_checks_they_are_gone(self):
        left = 'supabase_db_maz-object-authz-patched\nmaz_build_maz-object-authz-patched\nsupabase_db_other\n'
        self.assertEqual(self.clearing([left, ''])(), 'removed')
        self.assertTrue(self.stopped())
        self.assertIn(['docker', 'rm', '-f', 'maz_build_maz-object-authz-patched'], self.commands)
        self.assertFalse(any('other' in ' '.join(c) for c in self.commands if c[:2] != ['docker', 'ps']))

    def test_clear_fails_when_something_is_still_there_or_docker_cannot_be_asked(self):
        left = 'supabase_db_maz-object-authz-patched\n'
        with self.assertRaisesRegex(RuntimeError, 'container supabase_db_maz-object-authz-patched'):
            self.clearing([left, left])()

        def answer(cmd):
            return (1, '', 'Cannot connect to the Docker daemon') if cmd[0] == 'docker' else (0, '', '')
        self.run_commands(answer)
        with self.assertRaisesRegex(RuntimeError, 'not checked'):
            e1.clear(SAMPLES / 'patched', matrix=self.matrix)

    def test_clear_of_a_project_whose_id_cannot_be_read_fails(self):
        with self.assertRaisesRegex(RuntimeError, 'project id'):
            e1.clear(Path(self.tmp.name) / 'no-such-project', matrix=self.matrix)

    def test_what_docker_cannot_list_is_not_known_to_be_gone(self):
        import subprocess

        def answer(cmd):
            if cmd[:2] == ['docker', 'ps']:
                raise subprocess.TimeoutExpired(cmd, 60)
            if cmd[:3] == ['docker', 'volume', 'ls']:
                return 1, '', 'Cannot connect to the Docker daemon'
            return 0, '', ''
        self.run_commands(answer)
        left = e1.destroy(self.started_env())
        self.assertTrue(any(x.startswith('containers not checked') for x in left), left)
        self.assertTrue(any(x.startswith('volumes not checked') for x in left), left)

    def test_a_stop_command_that_does_not_complete_does_not_raise_from_destroy(self):
        import subprocess

        def answer(cmd):
            if cmd[1:2] == ['stop']:
                raise subprocess.TimeoutExpired(cmd, 300)
            return 0, '', ''
        self.run_commands(answer)
        self.assertEqual(e1.destroy(self.started_env()), [])  # nothing is listed: it is gone, however stop ended

    def test_a_reset_whose_database_command_fails_isolates_the_environment(self):
        def answer(cmd):
            if 'psql' in cmd:
                return 2, '', 'psql: error: connection to server failed'
            return 0, '', ''
        self.run_commands(answer)
        env = self.started_env()
        result = e1.reset(env, matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'snapshot_reset'))
        self.assertIn('connection to server failed', result.detail)
        self.assertFalse(env.usable)
        self.assertTrue(self.stopped())
        again = e1.reset(env, matrix=self.matrix)  # TK-SBX-010: not reused
        self.assertEqual((type(again), again.step), (e1.Blocked, 'snapshot_reset'))
        self.assertIn('isolated earlier', again.reason)

    def test_a_reset_that_cannot_stop_the_stack_is_still_blocked_and_isolated(self):
        import subprocess

        def answer(cmd):
            if cmd[1:2] in (['db'], ['stop']):
                raise subprocess.TimeoutExpired(cmd, 300)
            return 0, '', ''
        self.run_commands(answer)
        env = self.started_env()
        result = e1.reset(env, matrix=self.matrix)
        self.assertEqual((type(result), result.step), (e1.Blocked, 'snapshot_reset'))
        self.assertFalse(env.usable)

    def test_seeded_titles_are_read_one_a_line(self):
        self.run_commands(lambda cmd: (0, 'MARK A\nMARK-B\n', ''))
        self.assertEqual(e1._seeded_markers(self.started_env()), ['MARK A', 'MARK-B'])


class SourceBuildFastChecks(unittest.TestCase):
    """TK-SCP-001, TK-SBX-008, 〈定義：建置配方最低內容〉 來源與建置: tools, binary digest, lockfiles and
    build_commands are checked through e1.prepare() before any container or network is started."""

    def setUp(self):
        import hashlib
        from unittest import mock
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bin_path = Path(self.tmp.name) / 'fake-supabase'
        self.bin_path.write_bytes(b'#!/bin/sh\necho 2.122.0\n')
        self.bin_sha = hashlib.sha256(self.bin_path.read_bytes()).hexdigest()
        self.matrix = {'tools': {'supabase-cli': {'version': '2.122.0', 'binary_sha256': self.bin_sha}}}
        patcher = mock.patch.dict(os.environ, {'MAZ_SUPABASE_BIN': str(self.bin_path)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def prepare_copy(self, recipe_change=None, matrix=None):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        src = failing_copy(d, recipe_change=recipe_change)
        return e1.prepare(src, matrix=self.matrix if matrix is None else matrix)

    def test_tool_not_in_support_matrix_is_blocked_at_source_build(self):
        res = self.prepare_copy(lambda r: r['source_build'].update(tools=['unlisted-cli']))
        self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
        self.assertIn("'unlisted-cli' is not in the support matrix", res.reason)

    def test_tool_binary_digest_mismatch_is_blocked_at_source_build(self):
        wrong_matrix = {'tools': {'supabase-cli': {'version': '2.122.0', 'binary_sha256': '0' * 64}}}
        res = self.prepare_copy(matrix=wrong_matrix)
        self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
        self.assertIn('does not match the support matrix digest', res.reason)

    def test_missing_lockfile_is_blocked_at_source_build(self):
        res = self.prepare_copy(lambda r: r['source_build'].update(lockfiles=['package-lock.json']))
        self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
        self.assertIn("lockfiles not found: ['package-lock.json']", res.reason)

    BUILD_IMAGES = {'busybox': {'image': 'registry.test/busybox:1', 'digest': 'sha256:' + 'b' * 64}}

    def build_with(self, record=None, **source_build):
        """prepare() of a recipe with build commands, the sandbox replaced: returns the result and the calls.
        The recipe lists no migration, so a build that completes stops at service_init, before any container."""
        from unittest import mock
        from toolkit import sandbox
        done = {'image': 'registry.test/busybox:1@sha256:' + 'b' * 64, 'user': '65534:65534', 'network': 'none',
                'limits': dict(sandbox.DEFAULT), 'not_covered': ['x'], 'problem': None, 'removed': True,
                'commands': [{'exit_code': 0, 'limit': None, 'seconds': 0.1, 'output': 'ok'}]}

        def change(r):
            r['source_build'].update({'build_commands': ['make'], 'build_image': 'busybox', **source_build})
            r['service_init'].update(migrations=[])
        with mock.patch.object(sandbox, 'run', return_value={**done, **(record or {})}) as run:
            res = self.prepare_copy(change, matrix={**self.matrix, 'build_images': self.BUILD_IMAGES})
        return res, run

    def test_build_commands_run_in_the_sandbox_from_the_pinned_image_within_the_limits(self):
        from toolkit import sandbox
        res, run = self.build_with(build_commands=['npm ci --offline', 'npm run build'],
                                   resources={'build': {'memory_mb': 1024, 'disk_mb': 512}})
        self.assertEqual((type(res), res.step), (e1.Blocked, 'service_init'), res)  # the build completed
        self.assertEqual(res.measure['build'], {'attempts': 1, 'successes': 1})
        (project_dir, name, image, commands, limits), _ = run.call_args
        self.assertEqual(name, 'maz_build_maz-failure-sample')
        self.assertEqual(image, 'registry.test/busybox:1@sha256:' + 'b' * 64)
        self.assertEqual(commands, ['npm ci --offline', 'npm run build'])
        self.assertEqual(limits, {**sandbox.DEFAULT, 'memory_mb': 1024, 'disk_mb': 512})
        self.assertEqual(Path(project_dir).name, 'sample')

    def test_a_recipe_without_build_commands_starts_no_sandbox(self):
        res, run = self.build_with(build_commands=[])
        self.assertEqual((type(res), res.step), (e1.Blocked, 'service_init'))
        run.assert_not_called()

    def test_a_build_that_fails_or_runs_into_a_limit_blocks_source_build_with_its_output(self):
        failed = {'problem': 'build command 1 ran into the memory limit',
                  'commands': [{'exit_code': 137, 'limit': 'memory', 'seconds': 1.0, 'output': 'Killed'}]}
        res, _ = self.build_with(failed)
        self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
        self.assertIn('build command 1 ran into the memory limit', res.reason)
        self.assertIn('Killed', res.detail)
        self.assertIn('limit memory', res.detail)
        self.assertEqual(res.measure['build'], {'attempts': 1, 'successes': 0})

    def test_a_sandbox_that_could_not_be_removed_blocks_source_build(self):
        res, _ = self.build_with({'removed': False})
        self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
        self.assertIn('could not be removed', res.reason)

    def test_build_commands_need_an_image_the_support_matrix_pins_by_digest(self):
        for image in (None, 'node', 'registry.test/busybox:1', 7, ''):
            with self.subTest(image=image):
                res, run = self.build_with(build_image=image)
                self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
                self.assertIn('build_image', res.reason)
                run.assert_not_called()
        res = self.prepare_copy(lambda r: r['source_build'].update(build_commands=['make'], build_image='busybox'),
                                matrix={**self.matrix, 'build_images': {'busybox': {'image': 'registry.test/busybox:1'}}})
        self.assertIn('build_image', res.reason)  # a name without a digest pins nothing

    def test_build_commands_that_are_not_texts_are_blocked(self):
        for commands in ('make', [['make']], [''], ['  '], [None], {'run': 'make'}):
            with self.subTest(commands=commands):
                res, run = self.build_with(build_commands=commands)
                self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
                self.assertIn('build_commands', res.reason)
                run.assert_not_called()

    def test_a_recipe_cannot_ask_for_more_than_a_build_may_have(self):
        for build in ({'memory_mb': 10**6}, {'seconds': 10**6}, {'network': 'host'}, {'privileged': True}):
            with self.subTest(build=build):
                res, run = self.build_with(resources={'build': build})
                self.assertEqual((type(res), res.step), (e1.Blocked, 'source_build'))
                self.assertIn('resources.build', res.reason)
                run.assert_not_called()

    def test_the_support_matrix_pins_its_build_images_by_digest(self):
        images = e1.load_matrix()['build_images']
        self.assertTrue(images)
        for name, pinned in images.items():
            with self.subTest(name=name):
                self.assertRegex(pinned['digest'], r'^sha256:[0-9a-f]{64}$')
                self.assertTrue(pinned['image'])

    def test_valid_source_build_passes_and_advances_to_service_init(self):
        # Removing a migration from the recipe stops at service_init before creating any Docker network.
        res = self.prepare_copy(lambda r: r['service_init'].update(migrations=[]))
        self.assertEqual((type(res), res.step), (e1.Blocked, 'service_init'))


# The steps of a preparation, replaced so that prepare() ends Ready without Docker.
QUIET_STEPS = ('_check_migrations', '_service_images', '_start', '_check_test_data', '_create_observer', '_check_auth')


class OneEnvironmentPerHost(unittest.TestCase):
    """〈定義：E1 隔離〉 一台宿主機一個環境 (TK-ENV-003, TK-SBX-010, #117): one run at a time holds the E1
    environment; a run that cannot have it touches nothing. The commands are replaced at subprocess.run."""

    def setUp(self):
        from unittest import mock
        self.mock = mock
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lock = Path(self.tmp.name) / 'maz-e1.lock'
        for patcher in (mock.patch.object(e1, 'LOCK_PATH', self.lock),
                        mock.patch.dict(e1._host, {'fd': None, 'holders': 0})):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.commands = []

        def fake(cmd, **kwargs):
            import subprocess
            self.commands.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, '', '')
        patcher = mock.patch('subprocess.run', side_effect=fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def held_elsewhere(self):
        """Hold the lock through another open file, as another process would; returns the file descriptor."""
        import fcntl
        fd = os.open(self.lock, os.O_RDONLY | os.O_CREAT, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(os.close, fd)
        return fd

    def free(self):
        """Whether another process could take the lock now."""
        import fcntl
        fd = os.open(self.lock, os.O_RDONLY | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def ready_steps(self):
        """prepare() of the patched sample ends Ready: its steps are replaced, the lock is not."""
        mock = self.mock
        tools = ({'supabase-cli': '/nonexistent/supabase'}, None)
        patches = [mock.patch.object(e1, '_source_build', return_value=tools),
                   mock.patch.object(e1, '_check_health', return_value={}),
                   mock.patch.object(e1, '_profile', return_value={'mode': 'E1'})]
        patches += [mock.patch.object(e1, name) for name in QUIET_STEPS]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    # TK-SBX-009: a competing run cannot touch this environment.
    def test_a_run_that_cannot_have_the_environment_is_blocked_and_runs_no_command(self):
        self.held_elsewhere()
        result = e1.prepare(SAMPLES / 'patched')
        self.assertEqual((type(result), result.step), (e1.Blocked, 'source_build'))
        self.assertIn('another run on this host is using the E1 environment', result.reason)
        self.assertIn('nothing was started, stopped or removed', result.reason)
        self.assertEqual(self.commands, [])  # neither docker nor supabase: what is there may be the other run's

    def test_a_lock_another_user_created_is_named_with_that_user(self):
        # 〈定義：E1 隔離〉: whoever can write the temporary directory can create and hold the lock; a run that
        # cannot have it says who created it, instead of naming another run of its own
        self.held_elsewhere()
        with self.mock.patch.object(e1.os, 'getuid', return_value=os.getuid() + 1):
            result = e1.prepare(SAMPLES / 'patched')
        self.assertEqual((type(result), result.step), (e1.Blocked, 'source_build'))
        self.assertIn(f'the file was created by another user (', result.reason)
        self.assertIn(f'uid {os.getuid()})', result.reason)
        self.assertNotIn('another run on this host', result.reason)
        self.assertEqual(self.commands, [])

    def test_a_resume_that_cannot_have_the_environment_removes_nothing(self):
        self.held_elsewhere()
        with self.assertRaisesRegex(RuntimeError, 'another run on this host .* nothing was removed'):
            e1.clear(SAMPLES / 'patched')
        self.assertEqual(self.commands, [])

    def test_a_ready_environment_holds_it_until_it_is_destroyed(self):
        self.ready_steps()
        ready = e1.prepare(SAMPLES / 'patched')
        self.assertIsInstance(ready, e1.Ready)
        self.assertTrue(ready.env.holds_host)
        self.assertFalse(self.free())
        e1.destroy(ready.env)
        self.assertTrue(self.free())
        e1.destroy(ready.env)  # a second destroy lets go of nothing more
        self.assertEqual(e1._host['holders'], 0)

    def test_a_preparation_that_is_blocked_or_interrupted_lets_go_of_it(self):
        self.ready_steps()
        for raised, expect in ((e1._Stop(e1.Blocked('service_init', 'the stack failed to start')), e1.Blocked),
                               (KeyboardInterrupt(), KeyboardInterrupt)):
            with self.subTest(raised=type(raised).__name__):
                with self.mock.patch.object(e1, '_start', side_effect=raised):
                    if expect is e1.Blocked:
                        self.assertIsInstance(e1.prepare(SAMPLES / 'patched'), e1.Blocked)
                    else:
                        with self.assertRaises(KeyboardInterrupt):
                            e1.prepare(SAMPLES / 'patched')
                self.assertTrue(any(c[1:2] == ['stop'] for c in self.commands))  # what was started is stopped
                self.assertTrue(self.free())
                self.commands.clear()

    def test_a_build_that_fails_before_the_stack_exists_lets_go_of_it(self):
        with self.mock.patch.object(e1, '_source_build', side_effect=e1._Stop(e1.Blocked('source_build', 'no'))):
            self.assertIsInstance(e1.prepare(SAMPLES / 'patched'), e1.Blocked)
        self.assertTrue(self.free())

    def test_a_resume_lets_go_of_it_and_a_resume_in_the_holding_process_is_not_refused(self):
        self.assertEqual(e1.clear(SAMPLES / 'patched'), 'absent')
        self.assertTrue(self.free())
        self.ready_steps()
        ready = e1.prepare(SAMPLES / 'patched')  # this process holds it: clearing what it left is its own business
        self.assertEqual(e1.clear(SAMPLES / 'patched'), 'absent')
        self.assertFalse(self.free())
        e1.destroy(ready.env)
        self.assertTrue(self.free())

    def test_the_lock_of_a_process_that_ended_without_letting_go_can_be_taken(self):
        import subprocess
        import sys
        hold = ('import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CREAT, 0o644); '
                'fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); os._exit(0)')  # ends holding it, never unlocks
        holder = subprocess.Popen([sys.executable, '-I', '-c', hold, str(self.lock)])  # subprocess.run is replaced
        self.assertEqual(holder.wait(timeout=30), 0)
        self.assertIsNone(e1._take_host())
        e1._give_host()

    def test_invalid_project_id_in_config_toml_is_blocked(self):
        # P0-C: untrusted supabase/config.toml project_id must not inject Docker flags or regex metacharacters
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'supabase' / 'config.toml'
            cfg.parent.mkdir()
            for bad in ('-bad', 'foo.*bar', 'a/b', '', 'x' * 64):
                with self.subTest(project_id=bad):
                    cfg.write_text(f'project_id = {bad!r}\n', encoding='utf-8')
                    with self.assertRaises(e1._Stop) as raised:
                        e1._project_id(Path(tmp))
                    self.assertEqual(raised.exception.blocked.step, 'service_init')
            cfg.write_text('project_id = "valid_proj-01"\n', encoding='utf-8')
            self.assertEqual(e1._project_id(Path(tmp)), 'valid_proj-01')

