"""Loopback relays: the host's way into a stack on an internal network (〈定義：E1 隔離〉, TK-ENV-008).

A Docker network created with --internal publishes no port, so nothing on the host reaches the stack
through 127.0.0.1. A Relay listens on 127.0.0.1 only and passes each connection to an address given by
`lookup`, asked again for every connection because the container behind it is replaced by a restart.
A connection whose target cannot be found or reached is closed: the caller sees a failed request, never
an answer from somewhere else.

Every local user can connect to 127.0.0.1, and the pinned CLI gives the stack's database its fixed default
password. So a connection is let in only when the kernel says the socket it comes from belongs to the user the
toolkit runs as (〈定義：E1 隔離〉 宿主機入口): another user of the host, or a container that shares the host's
network as another user, is closed before anything reaches the stack.
"""
import os
import socket
import struct
import threading

PROC_NET = ('/proc/net/tcp', '/proc/net/tcp6')


def _proc_address(ip, port, width):
    """An IPv4 address and port as /proc/net/tcp (width 4) or tcp6 (width 16, as ::ffff:a.b.c.d) writes them:
    32-bit words in the host's byte order, in hex."""
    raw = socket.inet_aton(ip) if width == 4 else socket.inet_pton(socket.AF_INET6, '::ffff:' + ip)
    return ''.join(f'{w:08X}' for w in struct.unpack(f'={width // 4}I', raw)) + f':{port:04X}'


def _read_proc(path):
    with open(path, encoding='ascii') as stream:
        return stream.read()


def peer_uid(peer, listening, read=None):
    """The owner (uid) of the socket a connection to `listening` (ip, port) came from at `peer` (ip, port), as
    the kernel lists it; None when no listed socket matches."""
    read = read or _read_proc
    for path in PROC_NET:
        width = 16 if path.endswith('6') else 4
        local, remote = _proc_address(*peer, width), _proc_address(*listening, width)
        try:
            lines = read(path).splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 7 and fields[1] == local and fields[2] == remote:
                return int(fields[7])
    return None


class Relay:
    def __init__(self, port, lookup, inner_port, uid=None):
        """Listen on 127.0.0.1:port. Raises OSError when the port cannot be bound. Only connections from sockets
        of uid (by default the user the toolkit runs as) are passed on; `refused` counts the others."""
        self.port, self.lookup, self.inner_port = port, lookup, inner_port
        self.uid = os.getuid() if uid is None else uid
        self.refused = 0
        self._open = set()
        self._lock = threading.Lock()
        self._closed = False
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._server.bind(('127.0.0.1', port))
            self._server.listen(64)
        except OSError:
            self._server.close()
            raise
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def _accept(self):
        while True:
            try:
                client, peer = self._server.accept()
            except OSError:
                return
            if peer_uid(peer[:2], ('127.0.0.1', self.port)) != self.uid:
                self.refused += 1
                client.close()
                continue
            threading.Thread(target=self._relay, args=(client,), daemon=True).start()

    def _keep(self, sock):
        with self._lock:
            if self._closed:
                sock.close()
                return False
            self._open.add(sock)
            return True

    def _relay(self, client):
        if not self._keep(client):
            return
        upstream = None
        try:
            address = self.lookup()
            if not address:
                return
            upstream = socket.create_connection((address, self.inner_port), timeout=10)
            upstream.settimeout(None)
            if not self._keep(upstream):
                return
            back = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
            back.start()
            _pump(client, upstream)
            back.join()
        except Exception:  # whatever the lookup or the connection raised: this connection fails, the relay stays
            pass
        finally:
            for sock in (client, upstream):
                if sock is not None:
                    with self._lock:
                        self._open.discard(sock)
                    sock.close()

    def close(self):
        """Stop listening and drop every open connection; the port is free when this returns."""
        with self._lock:
            self._closed = True
            open_now = list(self._open)
        for sock in [self._server] + open_now:
            try:
                sock.shutdown(socket.SHUT_RDWR)  # wakes a thread blocked in accept() or recv()
            except OSError:
                pass
        self._server.close()
        # The kernel keeps the listening socket, and so the port, until the thread has left accept().
        self._acceptor.join(timeout=5)


def _pump(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass
