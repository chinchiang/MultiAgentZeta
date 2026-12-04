"""How the toolkit talks to a stack: an HTTP exchange and a command run in a container.

Each mechanism is written once. The provisioning identity (e1), the observer (observer) and the
actors (environment) each bring their own credentials and their own reading of the answer; none of them
reads another's. This is the seam where a script can stand in for the network and Docker (tests/scripted.py).
Interface of an adapter: http(method, url, headers, body, timeout) and docker_exec(container, command, env,
stdin, timeout), as the two functions below.
"""
import json
import os
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException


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


# No proxy, whatever http_proxy says (〈定義：E1 隔離〉 控制區送往堆疊的連線, #112): a proxy would receive the API key,
# the identities' tokens and the login passwords, and its answer would be judged as the stack's.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

# 〈定義：E1 隔離〉 子程序的環境變數 (TK-IDN-005, #112): a variable whose name says it holds a credential is not passed
# to a child process. The stack's CLI substitutes env(NAME) in the project's own config.toml, so whatever the
# toolkit holds could otherwise be pulled into the stack.
CREDENTIAL_NAME_PARTS = ('KEY', 'TOKEN', 'SECRET', 'PASSWORD', 'PASSWD', 'CREDENTIAL')


def child_env(passed=None):
    """The environment of a child process: this process's, without any variable whose name holds one of
    CREDENTIAL_NAME_PARTS, plus passed (name -> value), which the caller hands over on purpose."""
    kept = {k: v for k, v in os.environ.items() if not any(part in k.upper() for part in CREDENTIAL_NAME_PARTS)}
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
    not an exception, and so is a redirect, which is never followed. Raises RequestTimeout, or RequestFailed
    when there is no reply that can be read."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data is not None:
        req.add_header('Content-Type', 'application/json')
    where = f'{method} {_path(url)}'
    try:
        # Reading an error reply's body can fail too, so it sits inside the same handling.
        try:
            with _OPENER.open(req, timeout=timeout) as r:
                return r.status, Reply(r.read(), r.headers.get('Location'))
        except urllib.error.HTTPError as e:
            with e:
                return e.code, Reply(e.read(), e.headers.get('Location') if e.headers else None)
    except (TimeoutError, socket.timeout) as e:
        raise RequestTimeout(f'{where} exceeded {timeout} s') from e
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise RequestTimeout(f'{where} exceeded {timeout} s') from e
        raise RequestFailed(f'{where}: {e.reason}') from e
    except (OSError, HTTPException) as e:  # e.g. the connection was reset mid-reply
        raise RequestFailed(f'{where}: {e!r}') from e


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
                          timeout=timeout, input=stdin, env=child_env(env), start_new_session=True)
