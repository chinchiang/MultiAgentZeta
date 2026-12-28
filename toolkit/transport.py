"""How the toolkit talks to a stack: an HTTP exchange and a command run in a container.

Each mechanism is written once. The provisioning identity (e1), the observer (observer) and the
actors (environment) each bring their own credentials and their own reading of the answer; none of them
reads another's. This is the seam where a script can stand in for the network and Docker (tests/scripted.py).
Interface of an adapter: http(method, url, headers, body, timeout) and docker_exec(container, command, env,
stdin, timeout), as the two functions below.
"""
import contextlib
import io
import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPConnection, HTTPException, HTTPSConnection, IncompleteRead
from pathlib import Path


class RequestTimeout(Exception):
    """A request exceeded the test's time limit: an execution error, never a pass (〈定義：測試結果〉)."""


class RequestFailed(Exception):
    """A request got no HTTP response (connection refused or reset, a broken reply): an execution
    error for its case, never a pass, and never the end of the run (〈定義：測試結果〉, TK-RUN-001)."""


def _path(url):
    """The path and query of url: what an error names, not the host."""
    parts = urllib.parse.urlsplit(url)
    return parts.path + ('?' + parts.query if parts.query else '')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is answered as it is (〈定義：測試結果〉 重新導向, TK-SBX-004). Following it would send the API key
    and the identity's token to wherever the application under test points, and would report the target's
    answer as the answer of the request that was made."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Deadline:
    """The time one exchange may take altogether (〈定義：執行限制的執行〉 時間). A socket's timeout bounds each read,
    not the exchange: a server that sends a byte at a time, each within it, kept a request of 1 s going for 32 s.
    When the time is up the socket is shut down, and the read waiting on it ends at once."""

    def __init__(self, seconds):
        self.at, self.expired, self._timer = time.monotonic() + seconds, False, None

    def arm(self, sock):
        self._timer = threading.Timer(max(0.0, self.at - time.monotonic()), self._expire, args=(sock,))
        self._timer.daemon = True
        self._timer.start()

    def _expire(self, sock):
        self.expired = True
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def cancel(self):
        if self._timer is not None:
            self._timer.cancel()


# What an exchange reads of an error reply's body while its time limit holds: what the model adapters read of it
ERROR_BODY_LIMIT = 4096
RESPONSE_BODY_LIMIT = 10 * 1024 * 1024  # 10 MiB cap on HTTP response reads to prevent OOM in the control zone


# TK-RUN-001, TK-MOD-006, 〈定義：JSON 檔的巢狀上限〉: a JSON text nested deeper than this is unreadable. A fixed number of levels, so the result
# does not depend on the Python or its stack: from Python 3.14 json.loads is bounded by the C stack, and reads (or
# fails to decode) 100000 levels on a large one where a small one raises RecursionError. The secret scanner's bound.
MAX_JSON_DEPTH = 900


def loads_bounded(text, **options):
    """json.loads(text, **options), except that text whose arrays and objects open more than MAX_JSON_DEPTH deep
    (outside strings, counted without recursion, whether or not the text is valid JSON) raises RecursionError, as
    the parser does where it gives up first. Callers already read RecursionError as "nested too deeply"."""
    if isinstance(text, (bytes, bytearray)):
        text = text.decode('utf-8')
    if text.count('[') + text.count('{') > MAX_JSON_DEPTH:
        depth, in_string, escaped = 0, False, False
        for c in text:
            if in_string:
                if escaped:
                    escaped = False
                elif c == '\\':
                    escaped = True
                elif c == '"':
                    in_string = False
            elif c == '"':
                in_string = True
            elif c in '[{':
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise RecursionError(f'JSON nested deeper than {MAX_JSON_DEPTH} levels')
            elif c in ']}':
                depth = max(depth - 1, 0)
    return json.loads(text, **options)


def read_json_file(path):
    """(the JSON value, the bytes it was parsed from) of the file at path, read once: what a digest is taken of is
    what was parsed (#113). OSError when the file cannot be read; ValueError when it is not UTF-8, not JSON, or
    nested deeper than MAX_JSON_DEPTH (〈定義：JSON 檔的巢狀上限〉), so a caller has the two to catch."""
    data = Path(path).read_bytes()
    try:
        return loads_bounded(data.decode('utf-8')), data
    except RecursionError as e:
        raise ValueError(str(e)) from e  # the caller names the file, as for any other ValueError


# What says there is no file at a path: none there (ENOENT), or a part of the path is a file (ENOTDIR), so nothing can
# be under it. Every other OSError means a file may be there but cannot be opened, which is unreadable.
MISSING = (FileNotFoundError, NotADirectoryError)


def unreadable_reason(e):
    """Why a file could not be read, without its path, for a message that names the file once: an OSError's own
    text repeats the path ("[Errno 13] Permission denied: '...'"), its strerror does not."""
    return (e.strerror if isinstance(e, OSError) else None) or str(e)


def exists(path):
    """Whether there is a file at path: False only when there is none (ENOENT, or ENOTDIR: a part of the path is a
    file, so nothing can be under it). Any other failure to look, such as a directory that cannot be searched, is
    raised as OSError: such a file may be there but cannot be opened, which is unreadable, not missing
    (〈定義：JSON 檔的巢狀上限〉). Path.exists() says False for all of them."""
    try:
        os.stat(path)
    except MISSING:
        return False
    return True


def read_json(path):
    """The JSON value of the file at path, by the rules of read_json_file, for a caller that takes no digest of it."""
    return read_json_file(path)[0]


def read_bounded(stream, limit=RESPONSE_BODY_LIMIT):
    """Read at most `limit` bytes from a response stream; raise ValueError if the body exceeds `limit`,
    and raise IncompleteRead if a Content-Length response ends early."""
    remaining = getattr(stream, 'length', None)
    if isinstance(remaining, int) and remaining > limit:
        raise ValueError(f'response body exceeded {limit} bytes')
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'response body exceeded {limit} bytes')
    left = getattr(stream, 'length', None)
    if isinstance(left, int) and left > 0:
        raise IncompleteRead(data, left)
    return data


def _armed(connection, deadline):
    """`connection`, arming the deadline as soon as it is open."""
    class Connection(connection):
        def connect(self):
            super().connect()
            deadline.arm(self.sock)
    return Connection


def _bounded_handlers(deadline):
    """The handlers of the two schemes, whose connections end when the deadline does. Each opens its own scheme
    only (#163): a handler of plain HTTP that also answered for HTTPS was asked first, and has no TLS context."""
    class Plain(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_armed(HTTPConnection, deadline), req)

    class Secure(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_armed(HTTPSConnection, deadline), req, context=self._context)
    return Plain(), Secure()


def _opener_until(deadline, *handlers):
    """An opener with only HTTP/HTTPS handlers (no file://, ftp://, or data:) whose connections end when the deadline does."""
    opener = urllib.request.OpenerDirector()
    has_proxy = any(isinstance(h, urllib.request.ProxyHandler) or h is urllib.request.ProxyHandler for h in handlers)
    defaults = [urllib.request.UnknownHandler(), urllib.request.HTTPDefaultErrorHandler(),
                urllib.request.HTTPErrorProcessor()]
    if not has_proxy:
        defaults.insert(0, urllib.request.ProxyHandler())
    for handler in (*defaults, *handlers, *_bounded_handlers(deadline)):
        opener.add_handler(handler() if isinstance(handler, type) else handler)
    return opener


def _opener(deadline):
    """No proxy, whatever http_proxy says (〈定義：E1 隔離〉 控制區送往堆疊的連線, #112): a proxy would receive the API
    key, the identities' tokens and the login passwords, and its answer would be judged as the stack's. No
    redirect is followed, and the exchange ends when its deadline does."""
    return _opener_until(deadline, urllib.request.ProxyHandler({}), _NoRedirect)


@contextlib.contextmanager
def exchange(request, timeout, *handlers):
    """The response to a urllib request, open for reading, within `timeout` seconds altogether (〈定義：執行限制的執行〉
    時間): from the connection to the last byte read inside the with block. When the time is up the connection is
    shut down and TimeoutError raised, whatever the read it broke was doing, and also when the read came to an end
    because of it: what had arrived by then is not the reply (#168). An HTTPError is raised with the first
    ERROR_BODY_LIMIT bytes of its body already read, within the same time; another failure is raised as it is.
    handlers are those of urllib's opener besides its defaults (the model providers' connections keep the proxy of
    the environment, 〈定義：資料情境與預設路由〉)."""
    deadline = _Deadline(timeout)
    try:
        try:
            # Never follow 3xx redirects on outbound exchanges (e.g., model API calls carrying x-goog-api-key).
            with _opener_until(deadline, _NoRedirect, *handlers).open(request, timeout=timeout) as response:
                yield response
        except urllib.error.HTTPError as e:
            # Read here, while the time limit holds: read by the caller it was not bounded, and a body cut short
            # by the limit would be taken for what the provider said (#168)
            try:
                body = e.read(ERROR_BODY_LIMIT)
            except (OSError, HTTPException) as unread:
                if deadline.expired:
                    raise TimeoutError(f'the exchange exceeded {timeout:g} s') from unread
                body = b''
            finally:
                e.close()
            if deadline.expired:
                raise TimeoutError(f'the exchange exceeded {timeout:g} s') from e
            # the same error, holding the body that was read: the original's file is closed, and it caches its read
            raise urllib.error.HTTPError(e.url, e.code, e.msg, e.hdrs, io.BytesIO(body)) from None
        except (OSError, HTTPException) as e:
            if deadline.expired:
                raise TimeoutError(f'the exchange exceeded {timeout:g} s') from e
            raise
        # A reply without a length ends where its connection does, and the limit ends the connection: a read cut
        # short that way looks complete. Whatever arrived before the limit is not the reply (#168). A reply read in
        # full at the instant the limit fell is taken as cut short too: a timeout is an error, never a verdict.
        if deadline.expired:
            raise TimeoutError(f'the exchange exceeded {timeout:g} s')
    finally:
        deadline.cancel()

# 〈定義：E1 隔離〉 子程序的環境變數 (TK-IDN-005, #112, #181): a child process gets the variables it is known to need
# and no other. The stack's CLI substitutes env(NAME) in the project's own config.toml, so whatever the toolkit
# holds could otherwise be pulled into the stack, and a list of what looks like a credential always misses some
# (DB_PASS, MYSQL_PWD, PGPASS). What is passed: what a program needs to run at all, the Docker client's settings,
# proxies and certificate files, and the SSH agent socket a DOCKER_HOST of ssh:// uses.
CHILD_ENV_NAMES = frozenset((
    'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LANGUAGE', 'TZ', 'TMPDIR', 'TMP', 'TEMP', 'TERM',
    'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME',
    'DOCKER_HOST', 'DOCKER_CONFIG', 'DOCKER_CONTEXT', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY', 'DOCKER_API_VERSION',
    'DOCKER_DEFAULT_PLATFORM', 'SSH_AUTH_SOCK',
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
    'SSL_CERT_FILE', 'SSL_CERT_DIR'))
CHILD_ENV_PREFIXES = ('LC_',)  # the locale categories
# The operator names here, separated by commas or spaces, the further variables the children are to get. Such a
# name is still held to what a credential looks like, by name and by value.
CHILD_ENV_DECLARED = 'MAZ_CHILD_ENV'
# A name says nothing of what a value holds: a proxy URL can carry a password, so a listed variable is still left
# out when its value is a URL with a password in it, or holds a secret the built-in scanner finds.
CREDENTIAL_NAME_PARTS = ('KEY', 'TOKEN', 'SECRET', 'PASSWORD', 'PASSWD', 'CREDENTIAL', 'AUTH', 'DSN', 'PASS', 'PWD')
_URL_PASSWORD = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://[^/?#@\s]*:[^/?#@\s]*@')


def _value_holds_credential(value):
    if _URL_PASSWORD.search(value):
        return True
    from toolkit import secrets_scan  # not at the top: the scanner is not what every user of this module needs
    try:
        return bool(secrets_scan.Scanner(b'child-env-check-salt').scan(value))
    except secrets_scan.ScanFailed:  # e.g. a JWT nested too deep to judge: not passed on, as if it were one
        return True


def _passed_to_children(name, declared):
    if name in CHILD_ENV_NAMES or name.startswith(CHILD_ENV_PREFIXES):
        return True
    return name in declared and not any(part in name.upper() for part in CREDENTIAL_NAME_PARTS)


def child_env(passed=None):
    """The environment of a child process: of this process's variables, those in CHILD_ENV_NAMES, the locale
    categories and those the operator declared in MAZ_CHILD_ENV, each only if its value holds no credential (a
    URL with a password, a secret the scanner finds) and, for a declared one, its name does not say it holds one;
    plus passed (name -> value), which the caller hands over on purpose."""
    declared = set(re.split(r'[,\s]+', os.environ.get(CHILD_ENV_DECLARED, '')))
    kept = {k: v for k, v in os.environ.items()
            if _passed_to_children(k, declared) and not _value_holds_credential(v)}
    return {**kept, **(passed or {})}


class Reply(bytes):
    """The bytes of a reply, with where the reply pointed: location is the Location header of the response, as
    the server wrote it, or None. The toolkit never goes there (TK-SBX-004); it only notes it (TK-RUN-010)."""
    location = None

    def __new__(cls, body, location=None):
        reply = super().__new__(cls, body)
        reply.location = location
        return reply


def http(method, url, headers=None, body=None, timeout=15):
    """(status, Reply) of one HTTP exchange; body is a JSON value or None. An error status is an answer,
    not an exception, and so is a redirect, which is never followed. The whole exchange, from the connection to
    the last byte of the reply, takes at most `timeout` seconds. Raises RequestTimeout, or RequestFailed when
    there is no reply that can be read."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data is not None:
        req.add_header('Content-Type', 'application/json')
    where = f'{method} {_path(url)}'
    deadline = _Deadline(timeout)
    try:
        # Reading an error reply's body can fail too, so it sits inside the same handling.
        # A reply without a length ends where its connection does, and the limit ends the connection: a read it cut
        # short looks complete. What arrived before the limit is not the reply, so it is a timeout (#168), also for
        # a reply read in full at the instant the limit fell: a timeout is an error, never a verdict.
        try:
            with _opener(deadline).open(req, timeout=timeout) as r:
                status, reply = r.status, Reply(read_bounded(r), r.headers.get('Location'))
        except urllib.error.HTTPError as e:
            with e:
                status, reply = e.code, Reply(read_bounded(e), e.headers.get('Location') if e.headers else None)
        if deadline.expired:
            raise RequestTimeout(f'{where} exceeded {timeout} s')
        return status, reply
    except (TimeoutError, socket.timeout) as e:
        raise RequestTimeout(f'{where} exceeded {timeout} s') from e
    except urllib.error.URLError as e:
        if deadline.expired or isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise RequestTimeout(f'{where} exceeded {timeout} s') from e
        raise RequestFailed(f'{where}: {e.reason}') from e
    except (OSError, HTTPException, ValueError) as e:  # e.g. connection reset mid-reply or body exceeded RESPONSE_BODY_LIMIT
        if deadline.expired:  # the deadline shut the socket: the reply did not come in time
            raise RequestTimeout(f'{where} exceeded {timeout} s') from e
        raise RequestFailed(f'{where}: {e!r}') from e
    finally:
        deadline.cancel()


LOCAL_DOCKER = 'unix:///var/run/docker.sock'


def docker_env(passed=None):
    """TK-SBX-009. Override a persisted Docker context even when no host variable was exported."""
    env = child_env(passed)
    env.setdefault('DOCKER_HOST', LOCAL_DOCKER)
    if not str(env.get('DOCKER_HOST', '')).startswith('ssh://'):
        env.pop('SSH_AUTH_SOCK', None)
    return env


def docker_exec(container, command, env=None, stdin=None, timeout=60):
    """The CompletedProcess (text) of `docker exec` of command in container; env maps variable names to values
    passed in, stdin is text to feed it. Raises subprocess.TimeoutExpired, OSError or UnicodeDecodeError, as
    subprocess.run does.

    A value of env never appears among the arguments, which any process on the host can read: the command
    line names the variable only (`-e NAME`) and docker takes its value from this process's environment
    (TK-IDN-005: the observer's password stays inside the control area). It runs in a session of its own, so a
    Ctrl-C at the terminal reaches the toolkit and not the command (#118)."""
    flags = ['-i'] if stdin is not None else []
    for name in (env or {}):
        flags += ['-e', name]
    return subprocess.run(['docker', 'exec', *flags, container, *command], capture_output=True, text=True,
                          timeout=timeout, input=stdin, env=docker_env(env), start_new_session=True)
