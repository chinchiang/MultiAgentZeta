"""toolkit.transport: the HTTP exchange and the command run in a container, without Docker.

The HTTP tests answer from a server on the loopback interface; the docker_exec tests replace subprocess.run.
"""
import json
import socket
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from toolkit import transport


class _Handler(BaseHTTPRequestHandler):
    """Answers /redirect/<code> with that status and a Location to /target, and counts what reaches /target."""

    def _answer(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        if self.path.startswith('/redirect/'):
            self.send_response(int(self.path.rsplit('/', 1)[1]))
            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/target')
            body = b'moved'
        else:
            self.send_response(200)
            body = b'[{"title": "TARGET"}]'
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = do_DELETE = _answer

    def log_message(self, *args):  # keep the test output quiet
        pass


class RedirectsAreNotFollowed(unittest.TestCase):
    """〈定義：測試結果〉 重新導向, TK-SBX-004: a 3xx is the answer; no second request is made."""

    def setUp(self):
        self.server = HTTPServer(('127.0.0.1', 0), _Handler)
        self.server.seen = []
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f'http://127.0.0.1:{self.server.server_port}'

    def test_a_redirect_is_answered_as_it_is(self):
        for method, code in (('GET', 301), ('GET', 302), ('GET', 303), ('GET', 307), ('GET', 308),
                             ('POST', 302), ('PATCH', 307), ('DELETE', 308)):
            with self.subTest(method=method, code=code):
                self.server.seen.clear()
                body = {'a': 1} if method in ('POST', 'PATCH') else None
                status, raw = transport.http(method, f'{self.base}/redirect/{code}',
                                             {'apikey': 'KEY', 'Authorization': 'Bearer TOKEN'}, body, 5)
                self.assertEqual((status, raw), (code, b'moved'))
                self.assertEqual([path for _, path, _ in self.server.seen], [f'/redirect/{code}'])

    def test_the_reply_carries_where_the_redirect_pointed(self):
        # 〈定義：觀測紀錄〉 來源: the Location is noted, not requested.
        status, raw = transport.http('GET', f'{self.base}/redirect/302')
        self.assertEqual((status, raw.location), (302, f'{self.base}/target'))
        self.assertEqual([path for _, path, _ in self.server.seen], ['/redirect/302'])
        self.assertIsNone(transport.http('GET', f'{self.base}/target')[1].location)

    def test_a_request_that_is_not_redirected_is_answered_as_before(self):
        status, raw = transport.http('GET', f'{self.base}/target', {'apikey': 'KEY'}, None, 5)
        self.assertEqual((status, raw), (200, b'[{"title": "TARGET"}]'))
        self.assertEqual(len(self.server.seen), 1)


class ValuesPassedIntoAContainer(unittest.TestCase):
    """TK-IDN-005: a value handed to docker_exec is not among the arguments of the host process."""

    def run_it(self, **kwargs):
        with mock.patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
            transport.docker_exec('supabase_db_x', ['psql', '-c', 'select 1'], **kwargs)
        (argv,), options = run.call_args
        return argv, options

    def test_the_value_travels_in_the_environment_and_the_arguments_name_the_variable_only(self):
        argv, options = self.run_it(env={'PGPASSWORD': 'observer-secret'})
        self.assertEqual(argv, ['docker', 'exec', '-e', 'PGPASSWORD', 'supabase_db_x', 'psql', '-c', 'select 1'])
        self.assertNotIn('observer-secret', ' '.join(argv))
        self.assertEqual(options['env']['PGPASSWORD'], 'observer-secret')

    def test_the_rest_of_the_environment_is_kept_so_docker_still_finds_its_settings(self):
        with mock.patch.dict('os.environ', {'DOCKER_HOST': 'unix:///somewhere.sock'}):
            _, options = self.run_it(env={'PGPASSWORD': 'observer-secret'})
        self.assertEqual(options['env']['DOCKER_HOST'], 'unix:///somewhere.sock')

    def test_without_values_the_command_is_untouched_and_the_environment_holds_no_credential(self):
        with mock.patch.dict('os.environ', {'DOCKER_HOST': 'unix:///somewhere.sock', 'GEMINI_API_KEY': 'k'}):
            argv, options = self.run_it(stdin='select 1;')
        self.assertEqual(argv, ['docker', 'exec', '-i', 'supabase_db_x', 'psql', '-c', 'select 1'])
        # Since #112 the environment is always this process's minus its credentials, never all of it
        self.assertEqual(options['env']['DOCKER_HOST'], 'unix:///somewhere.sock')
        self.assertNotIn('GEMINI_API_KEY', options['env'])
        self.assertEqual(options['input'], 'select 1;')


# #112: the stack is reached directly, whatever http_proxy says. Run in a fresh interpreter, because the opener is
# built when toolkit.transport is imported and must not see the proxy then either.
PROXY_PROBE = r"""
import json, socket, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
proxy = socket.socket(); proxy.bind(('127.0.0.1', 0)); proxy.listen(5); proxy.settimeout(0.5)
hits = []
def accept():
    try:
        conn, _ = proxy.accept(); hits.append(conn.recv(4096).decode('latin-1')); conn.sendall(b'HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n'); conn.close()
    except OSError:
        pass
threading.Thread(target=accept, daemon=True).start()
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'[]')
    def log_message(self, *a): pass
stack = HTTPServer(('127.0.0.1', 0), H); threading.Thread(target=stack.serve_forever, daemon=True).start()
import os
os.environ['http_proxy'] = os.environ['HTTP_PROXY'] = 'http://127.0.0.1:%d' % proxy.getsockname()[1]
sys.path.insert(0, sys.argv[1])
from toolkit import transport
status, raw = transport.http('GET', 'http://127.0.0.1:%d/rest/v1/documents' % stack.server_port, {'apikey': 'KEY-NOT-FOR-A-PROXY'}, None, 5)
print(json.dumps({'status': status, 'body': bytes(raw).decode(), 'proxy_saw': hits}))
"""


class TheStackIsReachedWithoutAProxy(unittest.TestCase):
    """〈定義：E1 隔離〉 控制區送往堆疊的連線 (TK-SBX-004, TK-IDN-005, #112)."""

    def test_a_proxy_in_the_environment_receives_nothing(self):
        import json
        import os
        import sys
        from pathlib import Path
        env = {k: v for k, v in os.environ.items() if k.lower() not in ('no_proxy', 'http_proxy', 'https_proxy', 'all_proxy')}
        out = subprocess.run([sys.executable, '-I', '-c', PROXY_PROBE, str(Path(__file__).resolve().parents[2])],
                             capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout)
        self.assertEqual(got['proxy_saw'], [])  # the API key never reached it
        self.assertEqual((got['status'], got['body']), (200, '[]'))  # the answer is the stack's

    def test_the_opener_holds_no_proxy(self):
        # A ProxyHandler without proxies handles no scheme, so the opener holds none that would use one
        opener = transport._opener(transport._Deadline(1))
        self.assertEqual([h for h in opener.handlers if getattr(h, 'proxies', None)], [])


class AnExchangeEndsWithinItsTimeLimit(unittest.TestCase):
    """〈定義：執行限制的執行〉 時間: the time limit of a request bounds the whole exchange, not each read. A server
    that sends a byte at a time, each within the limit, kept a request of 1 s going for 32 s."""

    def slow_server(self, slow_headers):
        import threading
        import time
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        head = b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n'

        def serve():
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                data = head + b'12345678'
                start = 0 if slow_headers else len(head)
                try:
                    conn.sendall(data[:start])
                    for i in range(start, len(data)):
                        time.sleep(0.3)  # each byte within the read timeout of 1 s
                        conn.sendall(data[i:i + 1])
                except OSError:
                    pass  # the toolkit gave up on it
        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1]

    def test_a_reply_that_trickles_in_is_a_timeout_at_the_limit(self):
        import time
        for slow_headers in (False, True):
            with self.subTest(slow_headers=slow_headers):
                port = self.slow_server(slow_headers)
                began = time.monotonic()
                with self.assertRaisesRegex(transport.RequestTimeout, r'GET /x exceeded 1 s'):
                    transport.http('GET', f'http://127.0.0.1:{port}/x', timeout=1)
                self.assertLess(time.monotonic() - began, 1.5)

    def test_exchange_bounds_what_is_read_inside_it_and_lets_an_error_status_through(self):
        import time
        import urllib.error
        import urllib.request
        port = self.slow_server(slow_headers=False)
        began = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, 'the exchange exceeded 1 s'):
            with transport.exchange(urllib.request.Request(f'http://127.0.0.1:{port}/x'), 1,
                                    urllib.request.ProxyHandler({})) as response:
                response.read()
        self.assertLess(time.monotonic() - began, 1.5)
        import http.server
        import threading

        class Missing(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_error(404)

            def log_message(self, *args):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Missing)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.handle_request, daemon=True).start()
        with self.assertRaises(urllib.error.HTTPError) as raised:
            with transport.exchange(urllib.request.Request(f'http://127.0.0.1:{server.server_port}/x'), 1,
                                    urllib.request.ProxyHandler({})):
                pass
        raised.exception.close()
        self.assertEqual(raised.exception.code, 404)

    def test_a_reply_within_the_limit_is_read_whole(self):
        import http.server
        import threading

        class Quick(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'[]')

            def log_message(self, *args):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Quick)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.handle_request, daemon=True).start()
        self.assertEqual(transport.http('GET', f'http://127.0.0.1:{server.server_port}/x', timeout=1), (200, b'[]'))


class AReplyCutShortByTheLimitIsNoReply(unittest.TestCase):
    """#168: the time limit ends the connection, and a reply without a length ends where its connection does, so a
    read the limit cut short looked complete. What arrived before the limit is not the reply: a timeout, never
    half a body to be judged as a refusal or as nothing found."""

    def server(self, status=200, slow_headers=False, chunks=8, gap=0.3):
        """A server that answers with no Content-Length: the headers, then a byte every `gap` seconds."""
        import threading
        import time
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        head = f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n'.encode()

        def serve():
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                data = head + b'{"rows": [' + b'1,' * chunks
                start = 0 if slow_headers else len(head) + 10
                try:
                    conn.sendall(data[:start])
                    for i in range(start, len(data)):
                        time.sleep(gap)
                        conn.sendall(data[i:i + 1])
                except OSError:
                    pass  # the toolkit gave up on it
        threading.Thread(target=serve, daemon=True).start()
        return f'http://127.0.0.1:{srv.getsockname()[1]}/rest/v1/documents'

    def test_a_reply_without_a_length_that_trickles_past_the_limit_is_a_timeout(self):
        import time
        for status in (200, 403):
            for slow_headers in (False, True):
                with self.subTest(status=status, slow_headers=slow_headers):
                    url = self.server(status, slow_headers)
                    began = time.monotonic()
                    with self.assertRaisesRegex(transport.RequestTimeout, r'GET /rest/v1/documents exceeded 1 s'):
                        transport.http('GET', url, timeout=1)
                    self.assertLess(time.monotonic() - began, 1.5)

    def test_the_same_reply_within_the_limit_is_read_whole(self):
        url = self.server(chunks=3, gap=0.01)
        self.assertEqual(transport.http('GET', url, timeout=5), (200, b'{"rows": [1,1,1,'))

    def test_inside_an_exchange_a_read_cut_short_by_the_limit_is_a_timeout(self):
        import time
        import urllib.request
        url = self.server()
        began = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, 'the exchange exceeded 1 s'):
            with transport.exchange(urllib.request.Request(url), 1, urllib.request.ProxyHandler({})) as response:
                response.read()  # comes back with what arrived, as if that were all
        self.assertLess(time.monotonic() - began, 1.5)

    def test_an_error_body_that_trickles_is_read_within_the_limit_and_is_a_timeout(self):
        import time
        import urllib.request
        url = self.server(status=400, gap=1.0)  # each byte within a read timeout of 15 s: unbounded before #168
        began = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, 'the exchange exceeded 1 s'):
            with transport.exchange(urllib.request.Request(url), 1, urllib.request.ProxyHandler({})):
                pass
        self.assertLess(time.monotonic() - began, 1.5)

    def test_an_error_body_within_the_limit_is_given_with_the_error(self):
        import urllib.error
        import urllib.request
        url = self.server(status=400, chunks=3, gap=0.01)
        with self.assertRaises(urllib.error.HTTPError) as raised:
            with transport.exchange(urllib.request.Request(url), 5, urllib.request.ProxyHandler({})):
                pass
        with raised.exception:
            self.assertEqual((raised.exception.code, raised.exception.read(4096)), (400, b'{"rows": [1,1,1,'))

    def test_exchange_does_not_follow_redirects_and_read_bounded_caps_size(self):
        import io
        import threading
        import urllib.error
        import urllib.request
        seen = []
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(2)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(2):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    req_bytes = conn.recv(65536)
                    seen.append(req_bytes)
                    conn.sendall(
                        f'HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/steal\r\n'
                        f'Content-Length: 0\r\nConnection: close\r\n\r\n'.encode()
                    )
        threading.Thread(target=serve, daemon=True).start()
        req = urllib.request.Request(f'http://127.0.0.1:{port}/v1', headers={'x-goog-api-key': 'secret-key'})
        with self.assertRaises(urllib.error.HTTPError) as raised:
            with transport.exchange(req, 5, urllib.request.ProxyHandler({})):
                pass
        with raised.exception:
            self.assertEqual(raised.exception.code, 302)
        self.assertEqual(len(seen), 1)
        self.assertNotIn(b'/steal', seen[0])
        self.assertEqual(transport.read_bounded(io.BytesIO(b'abc'), limit=3), b'abc')
        with self.assertRaisesRegex(ValueError, 'exceeded 3 bytes'):
            transport.read_bounded(io.BytesIO(b'abcd'), limit=3)


CREDENTIALS = {'GEMINI_API_KEY': 'g-key', 'MAZ_REVIEW_GITHUB_TOKEN': 'gh-token', 'PGPASSWORD': 'pg-pass',
               'AWS_SECRET_ACCESS_KEY': 'aws', 'SOME_CLIENT_CREDENTIALS': 'c', 'db_passwd': 'p',
               # a name that says nothing of a credential, a value that holds one
               'DATABASE_URL': 'postgres://app:hunter2@db.internal/app', 'REDIS_URL': 'redis://:s3cret@cache:6379',
               'SUPABASE_DB_URL': 'postgresql://postgres:pw@127.0.0.1:54322/postgres', 'AUTH_HEADER': 'Bearer abc',
               'SENTRY_DSN': 'https://k@o1.ingest.example/1', 'LEAKED': 'sb_secret_0123456789abcdefghij',
               # #181: what a list of credential names missed, and a token under a name that says nothing
               'DB_PASS': 'p', 'MYSQL_PWD': 'p', 'PGPASS': 'p', 'PASSPHRASE': 'p', 'CI_JOB': 'sbp_' + '0123456789abcdef' * 2 + '01234567',
               'BASIC': 'Basic dXNlcjpwYXNz', 'PGCONN': 'host=db password=hunter2'}
# what a child does not need: nothing of it is a credential, and it is not passed either
UNLISTED = {'MAZ_SUPABASE_BIN': '/opt/supabase', 'HOME_URL': 'https://example.com/x', 'EDITOR': 'vi',
            'HTTP_PROXY_HOST': 'http://proxy@gw:8080', 'GIT_CONFIG_KEY_0': 'http.proxy', 'DOCKER_HOSTS': 'x', 'lang': 'x'}
NEEDED = {'PATH': '/usr/bin:/bin', 'HOME': '/home/u', 'DOCKER_HOST': 'ssh://builder@host', 'LANG': 'C.UTF-8',
          'LC_ALL': 'C.UTF-8', 'SSH_AUTH_SOCK': '/run/user/1000/ssh-agent', 'XDG_RUNTIME_DIR': '/run/user/1000',
          'HTTPS_PROXY': 'http://gw:8080', 'no_proxy': 'localhost', 'SSL_CERT_FILE': '/etc/ssl/ca.pem', 'TMPDIR': '/tmp'}


class ChildProcessesGetNoCredential(unittest.TestCase):
    """〈定義：E1 隔離〉 子程序的環境變數 (TK-IDN-005, #112)."""

    def setUp(self):
        patcher = mock.patch.dict('os.environ', {**CREDENTIALS, **UNLISTED, **NEEDED}, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_clean(self, env):
        self.assertIsNotNone(env)
        self.assertEqual(env, NEEDED)  # nothing else: no credential, and no variable a child has no use for

    def test_the_environment_of_a_child_drops_credentials_and_keeps_the_rest(self):
        self.assert_clean(transport.child_env())
        self.assertEqual(transport.child_env({'PGPASSWORD': 'observer'}), {**NEEDED, 'PGPASSWORD': 'observer'})  # on purpose

    def test_a_listed_variable_whose_value_holds_a_credential_is_not_passed(self):
        # a proxy with a password in its URL: the stack's CLI would hand it to the project's config
        for name, value in (('HTTPS_PROXY', 'http://user:hunter2@gw:8080'), ('DOCKER_HOST', 'tcp://u:pw@host:2376'),
                            ('LC_ALL', 'sb_secret_0123456789abcdefghij')):
            with self.subTest(name=name), mock.patch.dict('os.environ', {name: value}):
                self.assertEqual(transport.child_env(), {k: v for k, v in NEEDED.items() if k != name})

    def test_the_operator_declares_what_else_the_children_get(self):
        # #181: MAZ_CHILD_ENV widens the list, not what a credential is
        # CI_JOB: an access token under a name that says nothing (#182). A declared value is judged by what the
        # scanner knows: BASIC and PGCONN hold credentials it does not, and are the operator's to answer for.
        declared = 'EDITOR, MAZ_SUPABASE_BIN HOME_URL,GEMINI_API_KEY DB_PASS\tDATABASE_URL LEAKED CI_JOB NOT_SET'
        with mock.patch.dict('os.environ', {'MAZ_CHILD_ENV': declared}):
            env = transport.child_env()
        self.assertEqual(env, {**NEEDED, 'EDITOR': 'vi', 'MAZ_SUPABASE_BIN': '/opt/supabase',
                               'HOME_URL': 'https://example.com/x'})
        for declared in ('', ' ', ','):
            with self.subTest(declared=declared), mock.patch.dict('os.environ', {'MAZ_CHILD_ENV': declared}):
                self.assert_clean(transport.child_env())

    def test_a_value_that_cannot_be_scanned_is_not_passed(self):
        # 〈定義：E1 隔離〉 子程序的環境變數: a JWT nested too deep to judge, under a name that says nothing
        from toolkit import secrets_scan
        from toolkit.tests import jwts
        deep = jwts.with_payload(jwts.nested(secrets_scan.MAX_DEPTH + 1))
        with self.assertRaises(secrets_scan.ScanFailed):
            secrets_scan.Scanner(b'x' * 16).scan(deep)
        with mock.patch.dict('os.environ', {'PLAIN_SETTING': deep, 'MAZ_CHILD_ENV': 'PLAIN_SETTING'}):
            env = transport.child_env()
        self.assert_clean(env)  # declared, and still not passed

    def captured(self, call):
        seen = {}

        def fake_run(argv, **options):
            seen.update(argv=argv, **options)
            return subprocess.CompletedProcess(
                argv, 0, '{"rule_version": "maz-secrets-rules-v6", "hits": [], "masked": ""}', '')
        with mock.patch('subprocess.run', side_effect=fake_run):
            call()
        return seen

    def test_the_stack_cli_gets_no_credential(self):
        from toolkit import e1
        with self.assertRaisesRegex(e1._CommandFailed, 'default local Docker socket'):
            self.captured(lambda: e1._run(['supabase', 'start']))
        local = {'DOCKER_HOST': 'unix:///var/run/docker.sock'}
        expected_local = {k: v for k, v in {**NEEDED, **local}.items() if k != 'SSH_AUTH_SOCK'}
        with mock.patch.dict('os.environ', local):
            self.assertEqual(self.captured(lambda: e1._run(['supabase', 'start']))['env'], expected_local)
        self.assertNotIn('SSH_AUTH_SOCK', expected_local)
        self.assertIn('SSH_AUTH_SOCK', transport.docker_env())  # NEEDED uses ssh://

    def test_non_http_schemes_are_rejected_by_exchange_and_http(self):
        import urllib.error
        import urllib.request
        with self.assertRaises(urllib.error.URLError):
            with transport.exchange(urllib.request.Request('file:///etc/hosts'), timeout=5):
                pass
        with self.assertRaises(transport.RequestFailed):
            transport.http('GET', 'file:///etc/hosts', timeout=5)

    def test_docker_exec_passes_only_the_value_it_names(self):
        seen = self.captured(lambda: transport.docker_exec('db', ['psql'], env={'PGPASSWORD': 'observer'}))
        env = seen['env']
        self.assertEqual(env['PGPASSWORD'], 'observer')
        self.assertNotIn('GEMINI_API_KEY', env)
        self.assertNotIn('MAZ_REVIEW_GITHUB_TOKEN', env)
        self.assertNotIn('observer', ' '.join(seen['argv']))  # the value is never on the command line
        self.assertIn('PGPASSWORD', seen['argv'])

    def test_the_build_sandbox_docker_commands_get_no_credential(self):
        from toolkit import sandbox
        self.assert_clean(self.captured(lambda: sandbox._docker(['ps']))['env'])

    def test_the_rust_scanner_gets_no_credential(self):
        import sys
        from toolkit import rust_bridge
        scanner = rust_bridge.RustScanner(b'x' * 16, binary=sys.executable)
        self.assert_clean(self.captured(lambda: scanner.scan('text'))['env'])



class TerminalSignalsDoNotReachCommands(unittest.TestCase):
    """〈定義：中止與清理〉 強制中斷 (#118): the commands the toolkit starts run in a session of their own, so a
    Ctrl-C at the terminal reaches the toolkit, which decides, and not a `supabase stop` halfway through."""

    def options(self, call, popen=False):
        seen = {}

        def fake(argv, **options):
            seen.update(options)
            if popen:
                import io
                return mock.Mock(stdout=io.BytesIO(b''), wait=mock.Mock(return_value=0), returncode=0)
            return subprocess.CompletedProcess(argv, 0, '', '')
        with mock.patch('subprocess.Popen' if popen else 'subprocess.run', side_effect=fake):
            call()
        return seen

    def test_every_stack_and_docker_command_gets_a_session_of_its_own(self):
        from toolkit import e1, sandbox
        for name, call, popen in (
                ('the stack CLI', lambda: e1._run(['supabase', 'stop']), False),
                ('docker exec', lambda: transport.docker_exec('db', ['psql']), False),
                ('a docker command of the build sandbox', lambda: sandbox._docker(['ps']), False),
                ('a build command', lambda: sandbox._bounded(['docker', 'start', '-a', 'x'], 5), True)):
            with self.subTest(name):
                self.assertIs(self.options(call, popen).get('start_new_session'), True)

    def test_a_signal_to_the_toolkits_process_group_does_not_reach_a_command_it_started(self):
        import sys
        # The child sleeps; the parent's whole process group gets SIGTERM, as a terminal sends Ctrl-C to it.
        probe = ('import os, signal, subprocess, sys; sys.path.insert(0, sys.argv[1]); from toolkit import e1; '
                 'signal.signal(signal.SIGTERM, lambda *a: None); '
                 'import threading; threading.Timer(0.5, lambda: os.killpg(os.getpgrp(), signal.SIGTERM)).start(); '
                 'r = e1._run([sys.executable, "-c", "import time; time.sleep(1.5); print(\'done\')"], timeout=30); '
                 'print(r.returncode, r.stdout.strip())')
        from pathlib import Path
        out = subprocess.run([sys.executable, '-I', '-c', probe, str(Path(__file__).resolve().parents[2])],
                             capture_output=True, text=True, timeout=60, start_new_session=True)
        self.assertEqual(out.stdout.strip(), '0 done', out.stderr)  # the command ran to its end


class HttpsGoesThroughItsOwnHandler(unittest.TestCase):
    """#163: with the real opener, a request to an https address gets as far as its connection. The handler of
    plain HTTP also answered for HTTPS, was asked first and had no TLS context: every such request raised
    AttributeError before it connected, and no test went through the real opener over https."""

    def closed_port(self):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            return s.getsockname()[1]

    def test_a_request_to_an_https_address_that_refuses_the_connection_is_a_failed_request(self):
        for scheme in ('https', 'http'):
            with self.subTest(scheme=scheme), self.assertRaises(transport.RequestFailed) as raised:
                transport.http('GET', f'{scheme}://127.0.0.1:{self.closed_port()}/rest/v1/documents', timeout=5)
            self.assertIn('GET /rest/v1/documents', str(raised.exception))

    def test_an_https_request_speaks_tls_and_ends_at_its_time_limit_when_the_server_says_nothing(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        self.addCleanup(server.close)
        seen = []

        def accept():
            conn, _ = server.accept()
            seen.append(conn.recv(8))
            threading.Event().wait(3)  # never answers the handshake
            conn.close()
        threading.Thread(target=accept, daemon=True).start()
        with self.assertRaises(transport.RequestTimeout):
            transport.http('GET', f'https://127.0.0.1:{server.getsockname()[1]}/x', timeout=1)
        self.assertEqual(seen[0][:1], b'\x16')  # a TLS handshake record: the request did not go out in the clear

    def test_the_exchange_of_a_provider_reaches_its_connection_over_https_too(self):
        import urllib.error
        import urllib.request
        request = urllib.request.Request(f'https://127.0.0.1:{self.closed_port()}/v1/models/x:generateContent',
                                         data=b'{}', method='POST')
        with self.assertRaises(urllib.error.URLError) as raised:
            with transport.exchange(request, 5, urllib.request.ProxyHandler({})):
                pass
        self.assertIsInstance(raised.exception.reason, ConnectionRefusedError)

    def test_each_bounded_handler_opens_its_own_scheme_only(self):
        import urllib.request
        plain, secure = transport._bounded_handlers(transport._Deadline(5))
        self.assertIsInstance(plain, urllib.request.HTTPHandler)
        self.assertIsInstance(secure, urllib.request.HTTPSHandler)
        self.assertFalse(hasattr(plain, 'https_open'))
        self.assertNotIsInstance(plain, urllib.request.HTTPSHandler)


class JsonNestedTooDeeply(unittest.TestCase):
    """TK-RUN-001, TK-MOD-006: loads_bounded reads JSON as json.loads does, and text nested deeper than
    MAX_JSON_DEPTH raises RecursionError on every Python and stack, valid JSON or not."""
    LIMIT = transport.MAX_JSON_DEPTH

    def nested(self, levels, inner='0'):
        return '[' * levels + inner + ']' * levels

    def on_a_large_stack(self, text):
        """What loads_bounded does with text in a thread with a 1 GB stack: the value, or the exception."""
        out = {}

        def go():
            try:
                out['value'] = transport.loads_bounded(text)
            except Exception as e:  # noqa: BLE001 - what was raised is what the test looks at
                out['raised'] = e
        before = threading.stack_size(1024 * 1024 * 1024)
        try:
            t = threading.Thread(target=go)
            t.start()
            t.join()
        finally:
            threading.stack_size(before)
        return out

    def test_it_reads_what_json_loads_reads(self):
        for text in ('{"a": [1, {"b": "x[{"}]}', '"plain"', '[]', self.nested(self.LIMIT)):
            with self.subTest(text=text[:20]):
                self.assertEqual(transport.loads_bounded(text), json.loads(text))
        self.assertEqual(transport.loads_bounded(b'{"a": 1}'), {'a': 1})

    def test_one_level_past_the_limit_raises(self):
        with self.assertRaises(RecursionError):
            transport.loads_bounded(self.nested(self.LIMIT + 1))
        with self.assertRaises(RecursionError):
            transport.loads_bounded('{"a": ' * (self.LIMIT + 1) + '0' + '}' * (self.LIMIT + 1))

    def test_brackets_in_strings_are_not_levels(self):
        text = json.dumps(['[' * 5000, '{\\"' * 3000])
        self.assertEqual(transport.loads_bounded(text), json.loads(text))

    def test_a_large_stack_does_not_change_the_answer(self):
        for text in (self.nested(100000), '[' * 200000):  # valid, and not even complete
            with self.subTest(length=len(text)):
                self.assertIsInstance(self.on_a_large_stack(text).get('raised'), RecursionError)
        self.assertEqual(self.on_a_large_stack(self.nested(self.LIMIT)).get('value'), json.loads(self.nested(self.LIMIT)))



class AJsonFileIsReadOnceWithTheFixedLimit(unittest.TestCase):
    """〈定義：JSON 檔的巢狀上限〉: read_json_file gives the value and the bytes it was parsed from; a file it cannot
    read is OSError, one that is not UTF-8, not JSON or nested past 900 levels is ValueError."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / 'file.json'

    def test_the_value_and_the_bytes_it_was_parsed_from(self):
        self.path.write_bytes('{"a": ["確認"]}'.encode('utf-8'))
        self.assertEqual(transport.read_json_file(self.path), ({'a': ['確認']}, '{"a": ["確認"]}'.encode('utf-8')))

    def test_900_levels_are_read_and_901_are_not(self):
        self.path.write_text('[' * 900 + ']' * 900, encoding='utf-8')
        doc, _ = transport.read_json_file(self.path)
        for _ in range(899):
            doc = doc[0]
        self.assertEqual(doc, [])
        for levels in (901, 100000):
            with self.subTest(levels=levels):
                self.path.write_text('[' * levels + ']' * levels, encoding='utf-8')
                with self.assertRaises(ValueError):
                    transport.read_json_file(self.path)

    def test_what_is_not_json_is_a_value_error_and_a_missing_file_an_os_error(self):
        for data in (b'\xff\xfe', b'not json', b''):
            with self.subTest(data=data):
                self.path.write_bytes(data)
                with self.assertRaises(ValueError):
                    transport.read_json_file(self.path)
        with self.assertRaises(OSError):
            transport.read_json_file(self.path.with_name('gone.json'))


    def test_read_json_gives_only_the_value_by_the_same_rules(self):
        self.path.write_text('{"a": ["確認"]}', encoding='utf-8')
        self.assertEqual(transport.read_json(self.path), {'a': ['確認']})
        self.path.write_text('[' * 901 + ']' * 901, encoding='utf-8')
        with self.assertRaises(ValueError):
            transport.read_json(self.path)
        with self.assertRaises(OSError):
            transport.read_json(self.path.with_name('gone.json'))


if __name__ == '__main__':
    unittest.main()
