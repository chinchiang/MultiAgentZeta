"""TK-SUP-002. Interpose on the pinned Supabase CLI's local Docker connection during start and reset.

Only the trusted CLI sees this temporary socket. This is an image selection check, not
a sandbox for arbitrary Docker clients. Each request uses a fresh upstream connection.
"""
import contextlib
import json
import re
import select
import socket
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, urlsplit

from toolkit import transport


KONG_CLI_TAG = 'public.ecr.aws/supabase/kong:2.8.1'
CLI_TEMPLATE = '/home/kong/custom_nginx.template'
KONG_TEMPLATE = '/usr/local/kong/custom_nginx.template'


class AbsentService(Exception):
    """The CLI asks to restart optional services even when they were never created."""


def _configure_kong(request, *, derived=False):
    """Adapt only CLI 2.122.0's nginx template. Keep the image user and TLS paths."""
    cmd = request.get('Cmd')
    events = 'events {\n    multi_accept on;'
    if not (isinstance(cmd, list) and len(cmd) == 2 and cmd[0] == '-c' and isinstance(cmd[1], str)
            and cmd[1].count(CLI_TEMPLATE) == 2 and cmd[1].count(events) == 1):
        raise ValueError('unexpected Kong entrypoint or nginx template')
    # The Ubuntu image's non-root user owns its prefix, not /home/kong.
    # Kong 3 exhausts nginx's default 512 connections during worker initialization.
    # The verified compatibility layer already installs a writable home and patches the template.
    if not derived:
        cmd[1] = cmd[1].replace(CLI_TEMPLATE, KONG_TEMPLATE).replace(
            events, "include 'nginx-inject.conf';\n" + events + '\n    worker_connections 1024;')
    # Kong 3's generated include configures LMDB for DB-less routing. Disable
    # the default request debugger, which otherwise logs its token at startup.
    env = request.setdefault('Env', [])
    if not isinstance(env, list) or not all(isinstance(item, str) for item in env):
        raise ValueError('invalid Kong environment')
    request['Env'] = [item for item in env if item.partition('=')[0] != 'KONG_REQUEST_DEBUG']
    request['Env'].append('KONG_REQUEST_DEBUG=off')
    health = request.setdefault('Healthcheck', {})
    if not isinstance(health, dict):
        raise ValueError('invalid Kong health check')
    health['Interval'] = 5_000_000_000  # nanoseconds, within the CLI readiness deadline


def digest_reference(image, digest):
    """TK-SUP-002. Select the same immutable reference for E1 and the SBOM."""
    return image.rsplit(':', 1)[0] + '@' + digest


def _inside(path, directory):
    return path == directory or directory in path.parents


def _enforce_host_config(request, *, host_limits=None, project_dir=None):
    """TK-SBX-001, TK-SBX-002, TK-SBX-003, TK-SBX-005. Enforce container isolation and resource limits at creation time,
    before `supabase start` runs untrusted migrations and seed scripts."""
    host = request.get('HostConfig')
    if host is not None and not isinstance(host, dict):
        raise ValueError('invalid container HostConfig')
    if host is not None:
        if host.get('Privileged'):
            raise ValueError('privileged containers are not allowed')
        if host.get('CapAdd'):
            raise ValueError('added Linux capabilities are not allowed')
        if host.get('Devices'):
            raise ValueError('host device mounts are not allowed')
        if host.get('PidMode'):
            raise ValueError('custom PidMode is not allowed')
        ipc_mode = host.get('IpcMode')
        if isinstance(ipc_mode, str) and (ipc_mode == 'host' or ipc_mode.startswith('container:')):
            raise ValueError('shared IpcMode is not allowed')
        root = Path(project_dir).resolve() if project_dir is not None else None
        toolkit_dir = Path(__file__).resolve().parent
        for bind in host.get('Binds') or ():
            if not isinstance(bind, str):
                raise ValueError('invalid bind mount specification')
            src, _, rest = bind.partition(':')
            dst = rest.partition(':')[0]
            if src.endswith('docker.sock') or dst.endswith('docker.sock'):
                raise ValueError('mounting the Docker control socket is not allowed')
            if root is not None and src.startswith('/'):
                resolved = Path(src).resolve()
                if resolved.name == 'docker.sock' or not _inside(resolved, root) or _inside(resolved, toolkit_dir) or _inside(toolkit_dir, resolved):
                    raise ValueError('bind mount outside the project under test is not allowed')
        for mount in host.get('Mounts') or ():
            if not isinstance(mount, dict):
                raise ValueError('invalid mount specification')
            src = str(mount.get('Source', ''))
            dst = str(mount.get('Target', ''))
            kind = mount.get('Type')
            if src.endswith('docker.sock') or dst.endswith('docker.sock'):
                raise ValueError('mounting the Docker control socket is not allowed')
            if kind == 'bind' and root is not None:
                if not src:
                    raise ValueError('bind mount without source is not allowed')
                resolved = Path(src).resolve()
                if resolved.name == 'docker.sock' or not _inside(resolved, root) or _inside(resolved, toolkit_dir) or _inside(toolkit_dir, resolved):
                    raise ValueError('bind mount outside the project under test is not allowed')
    if host_limits is not None:
        host = request.setdefault('HostConfig', {})
        host['NanoCpus'] = int(host_limits['cpus'] * 10**9)
        host['Memory'] = host_limits['memory_mb'] * 2**20
        host['MemorySwap'] = host['Memory']
        host['PidsLimit'] = host_limits['pids']


def pinned_request(method, path, body, images, verify_start=None, *, host_limits=None, project_dir=None):
    """TK-SUP-002. Replace a mutable tag with the local image ID verified before startup."""
    endpoint = re.sub(r'^/v[0-9.]+/', '/', unquote(urlsplit(path).path)).rstrip('/')
    derived = any(tag.endswith('.invalid/supabase/kong:2.8.1') for tag in images)
    if method == 'POST':
        if endpoint.startswith('/images/') or endpoint in ('/build', '/commit'):
            raise ValueError('image pulls and mutations are disabled during service initialization')
        start = re.fullmatch(r'/containers/([a-zA-Z0-9_.-]+)/(?:start|restart|unpause)', endpoint)
        if start and (not verify_start or not verify_start(start[1])):
            raise ValueError('container start requested for an unverified image')
        if not derived and re.fullmatch(r'/containers/supabase_kong_[a-zA-Z0-9_-]+/exec', endpoint):
            # db reset calls reloadKong to refresh upstream addresses.
            request = transport.loads_bounded(body.decode())
            if isinstance(request, dict) and request.get('Cmd') == ['kong', 'reload', '--nginx-conf', CLI_TEMPLATE]:
                request['Cmd'][-1] = KONG_TEMPLATE
                return json.dumps(request).encode()
        if endpoint == '/containers/create':
            request = transport.loads_bounded(body.decode())
            image = request.get('Image') if isinstance(request, dict) else None
            if not isinstance(image, str) or image not in images:
                raise ValueError('container image outside the support matrix')
            if image == KONG_CLI_TAG or image.endswith('.invalid/supabase/kong:2.8.1'):
                _configure_kong(request, derived=derived)
            _enforce_host_config(request, host_limits=host_limits, project_dir=project_dir)
            request['Image'] = images[image]
            return json.dumps(request).encode()
    return body


def inspect_path(path, images):
    # The CLI checks for a locally cached image before deciding to pull.
    match = re.fullmatch(r'(/(?:v[0-9.]+/)?images/)(.+)(/json(?:\?.*)?)', path)
    if match:
        verified = images.get(unquote(match[2]))
        if verified:
            return match[1] + verified + match[3]
    return path


class _Request(BaseHTTPRequestHandler):
    rbufsize = 0  # upgraded Docker exec connections continue as a byte stream

    def log_message(self, *args):
        pass  # paths and bodies can contain credentials

    def read_exact(self, length):
        body = bytearray()
        while len(body) < length:
            part = self.rfile.read(min(65536, length - len(body)))
            if not part:
                raise ValueError('incomplete Docker request')
            body.extend(part)
        return bytes(body)

    def read_body(self):
        if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
            chunks = []
            while True:
                length = int(self.rfile.readline(128).strip(), 16)
                if length < 0:
                    raise ValueError('invalid chunk')
                part = self.read_exact(length)
                if self.read_exact(2) != b'\r\n':
                    raise ValueError('incomplete chunk')
                if not length:
                    return b''.join(chunks)
                chunks.append(part)
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('unsupported request framing')
        length = int(self.headers.get('Content-Length', 0))
        if length < 0:
            raise ValueError('invalid request length')
        return self.read_exact(length)

    def forward(self):
        try:
            self.proxy()
        except (ConnectionResetError, BrokenPipeError):
            # The CLI closes streams when it has seen enough of the container log.
            self.close_connection = True

    def proxy(self):
        self.close_connection = True
        try:
            body = self.read_body()
            body = pinned_request(self.command, self.path, body, self.server.images, self.server.verify_start,
                                  host_limits=self.server.host_limits, project_dir=self.server.project_dir)
        except AbsentService:
            # Return Docker's missing-container status without forwarding a start.
            self.send_error(404, 'No such container')
            return
        except (ValueError, RecursionError) as error:
            self.server.denied = str(error) if type(error) is ValueError else 'invalid request'
            self.send_error(403, 'unverified image, pull or invalid Docker request')
            return
        path = inspect_path(self.path, self.server.images) if self.command == 'GET' else self.path
        headers = [f'{self.command} {path} {self.request_version}']
        for name, value in self.headers.items():
            if name.lower() not in ('connection', 'content-length', 'transfer-encoding'):
                headers.append(f'{name}: {value}')
        upgrade = self.headers.get('Upgrade')
        headers.append('Connection: Upgrade' if upgrade else 'Connection: close')
        headers.append(f'Content-Length: {len(body)}')
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.connect('/var/run/docker.sock')
            upstream.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode('latin1') + body)
            readers = [upstream, self.connection]
            while readers:
                for src in select.select(readers, [], [])[0]:
                    data = src.recv(65536)
                    if not data:
                        if src is upstream:
                            return
                        upstream.shutdown(socket.SHUT_WR)
                        readers.remove(src)
                    elif src is upstream:
                        self.connection.sendall(data)
                    elif upgrade:
                        upstream.sendall(data)
                    else:
                        return

    do_POST = do_GET = do_HEAD = do_DELETE = do_PUT = forward


@contextlib.contextmanager
def guard(images, verify_start, *, host_limits=None, project_dir=None):
    with tempfile.TemporaryDirectory() as directory:
        path = directory + '/docker.sock'
        with socketserver.ThreadingUnixStreamServer(path, _Request) as server:
            server.daemon_threads = True
            server.images = images
            server.verify_start = verify_start
            server.host_limits = host_limits
            server.project_dir = project_dir
            server.denied = False
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join()
