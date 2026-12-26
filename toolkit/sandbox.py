"""Build sandbox: where the build commands of the project under test run (〈定義：建置沙盒〉, TK-SBX-008).

Interface:
  limits(resources) -> (limits, problem)     the limits a recipe asks for, within MAXIMUM
  run(project_dir, name, image, commands, limits) -> record

A build command is the project's own code, so it is untrusted (TK-SBX-007). One container holds a whole build:
no network, an unprivileged user without capabilities, a read-only root, the source mounted read-only at /src
and one writable place, /work, held in memory and bounded in size. Nothing of the host but the source is
mounted and no variable of this process is passed in. The container is removed whatever happens.

The record is free of command output except for the last lines of each command, which are untrusted text.
"""
import os
import re
import signal
import subprocess
import threading
import time
from collections import deque

from toolkit import transport

USER = '65534:65534'  # nobody: no account of the host, no capability
SOURCE, WORK = '/src', '/work'
CONTROLLER_FORMAT = '{{.MemoryLimit}} {{.CPUCfsQuota}} {{.PidsLimit}}'
LIMIT_NAMES = ('cpus', 'memory_mb', 'pids', 'disk_mb', 'seconds')
DEFAULT = {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024, 'seconds': 600}
MAXIMUM = {'cpus': 4, 'memory_mb': 8192, 'pids': 1024, 'disk_mb': 4096, 'seconds': 3600}
OUTPUT_KEPT = 64 * 1024  # bytes of a command's output this process holds, however much the command prints
BACKSTOP = 60  # seconds the container outlives its time limit if this process is gone and cannot kill it

# What the sandbox does not cover; reported as it is (TK-SBX-007, TK-EVD-014).
NOT_COVERED = (
    'the sandbox is a container on the host kernel: it is not a virtual machine (TK-SBX-006, TK-SBX-007)',
    'the CPU limit slows a build down, it does not end it; the time limit ends it (TK-SBX-003)',
    'no download is possible in the sandbox: a build that fetches packages fails (TK-SBX-004)',
)


def controllers_available(code, output):
    # Rootless Docker can silently ignore resource flags. Require explicit support (TK-SBX-003).
    return code == 0 and output.split() == ['true', 'true', 'true']


def limits(resources):
    """The limits of a build from a recipe's `resources`: `resources.build` may set any of LIMIT_NAMES up to
    MAXIMUM; what it leaves out takes DEFAULT. Returns (limits, None) or (None, why they cannot be used)."""
    asked = resources.get('build', {}) if isinstance(resources, dict) else {}
    if not isinstance(asked, dict):
        return None, 'resources.build must be an object'
    unknown = sorted(set(asked) - set(LIMIT_NAMES))
    if unknown:
        return None, f'resources.build has unknown limits: {unknown}'
    out = dict(DEFAULT)
    for name, value in asked.items():
        whole = name != 'cpus'
        if isinstance(value, bool) or not isinstance(value, int if whole else (int, float)) or not value > 0:
            return None, f'resources.build.{name} must be a positive {"whole " if whole else ""}number'
        if value > MAXIMUM[name]:
            return None, f'resources.build.{name} is {value}, above the most a build may have ({MAXIMUM[name]})'
        out[name] = value
    if out['disk_mb'] >= out['memory_mb']:
        return None, 'resources.build.disk_mb must be below memory_mb: the work area is held in memory'
    return out, None


def _flags(project_dir, name, limit):
    memory = f'{limit["memory_mb"]}m'
    return ['--name', name, '--network', 'none', '--user', USER, '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--read-only',
            '--cpus', str(limit['cpus']), '--memory', memory, '--memory-swap', memory,
            '--pids-limit', str(limit['pids']),
            '--mount', f'type=bind,source={project_dir},target={SOURCE},readonly',
            '--tmpfs', f'{WORK}:rw,exec,nosuid,nodev,size={limit["disk_mb"]}m,uid=65534,gid=65534,mode=0700',
            '--workdir', WORK, '--env', f'HOME={WORK}', '--entrypoint', 'sleep']


def _docker(args, timeout=60):
    """(exit code, output) of a short Docker command; (None, why) when it did not complete."""
    try:
        r = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout,
                           env=transport.docker_env(), start_new_session=True)  # #118: no terminal signal
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError) as e:
        return None, type(e).__name__
    return r.returncode, (r.stdout + r.stderr).strip()


def _bounded(argv, timeout):
    """Run a program. Returns (exit code, the end of its output); the exit code is None when it was still
    running at the timeout, and it is killed then. Only the last OUTPUT_KEPT bytes are held: the output is the
    build's, and a build may print without end."""
    try:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=transport.docker_env(), start_new_session=True)  # #118: no terminal signal
    except OSError as e:
        return 127, type(e).__name__
    kept = deque()
    size = [0]

    def drain():
        while chunk := p.stdout.read(8192):
            kept.append(chunk)
            size[0] += len(chunk)
            while size[0] - len(kept[0]) >= OUTPUT_KEPT:
                size[0] -= len(kept.popleft())
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        code = p.wait(timeout=max(timeout, 0.1))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            p.kill()
        p.wait()
        code = None
    reader.join(timeout=5)
    if not reader.is_alive():
        p.stdout.close()
    return code, b''.join(list(kept))[-OUTPUT_KEPT:].decode('utf-8', 'replace')


def _exec(name, argv, timeout):
    """Run a program in the sandbox, as _bounded() does."""
    return _bounded(['docker', 'exec', '--workdir', WORK, name, *argv], timeout)


def _count(text, key):
    """The counter `key` of a cgroup events file, 0 when it is not there."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == key and parts[1].isdigit():
            return int(parts[1])
    return 0


def _events(name, container_id, file):
    """(ok, text) of a cgroup events file of the sandbox. It is read on the host where the host shows it, which
    needs no process in a container that may have none left to give; else by one program started straight in the
    container, without a shell."""
    for path in (f'/sys/fs/cgroup/system.slice/docker-{container_id}.scope/{file}',
                 f'/sys/fs/cgroup/docker/{container_id}/{file}'):
        try:
            with open(path, encoding='ascii') as f:
                return True, f.read()
        except (OSError, UnicodeDecodeError):
            continue
    code, text = _exec(name, ['cat', f'/sys/fs/cgroup/{file}'], 10)
    return code == 0, text


def _limit_hit(name, failed):
    """Which limit the sandbox ran into so far, read from the container itself: the kernel counts the processes
    it killed for memory and the forks it refused. A full work area is only looked for after a failure."""
    _, state = _docker(['inspect', '-f', '{{.Id}} {{.State.OOMKilled}}', name])
    container_id, _, killed = state.partition(' ')
    container_id = container_id if container_id.isalnum() else 'unknown'
    _, mem_text = _events(name, container_id, 'memory.events')
    if killed == 'true' or _count(mem_text, 'oom_kill'):
        return 'memory'
    pids_ok, pids_text = _events(name, container_id, 'pids.events')
    if _count(pids_text, 'max'):
        return 'pids'
    if not pids_ok and failed and any(hint in pids_text.lower()
                                      for hint in ('resource temporarily unavailable', 'cannot fork', "can't fork", 'pids')):
        return 'pids'
    if failed:
        _, free = _exec(name, ['df', '-Pk', WORK], 10)
        fields = free.splitlines()[-1].split() if free.strip() else []
        if len(fields) >= 4 and fields[3] == '0':
            return 'disk'
    return None


# TK-ARC-002: keep build code outside the control and observer zones.
def run(project_dir, name, image, commands, limit):
    """Run the build commands, in order, in one sandbox named `name` from `image` (a reference with its digest).

    Returns the record of the build: {'image', 'user', 'network', 'limits', 'not_covered', 'commands',
    'problem', 'removed'}. `commands` has one entry for each command that ran: its exit code (None when it was
    ended), the limit it ran into ('time', 'memory', 'pids', 'disk' or None), its seconds and the end of its
    output. `problem` is None when every command returned 0 without running into a limit; the build stops at
    the first command that did not. `removed` says whether the container is gone."""
    record = {'image': image, 'user': USER, 'network': 'none', 'limits': dict(limit),
              'not_covered': list(NOT_COVERED), 'commands': [], 'problem': None, 'removed': False}
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', name):
        record.update(problem=f'invalid sandbox container name: {name!r}', removed=True)
        return record
    if ',' in str(project_dir):
        record.update(problem='the source path holds a comma and cannot be mounted', removed=True)
        return record
    if not controllers_available(*_docker(['info', '--format', CONTROLLER_FORMAT])):
        record.update(problem='Docker cannot confirm memory, CPU and PID limits before build', removed=True)
        return record
    _docker(['rm', '-f', name])
    try:
        code, said = _docker(['run', '-d', *_flags(project_dir, name, limit), image,
                              str(int(limit['seconds']) + BACKSTOP)], timeout=600)
        if code != 0:
            record['problem'] = f'the sandbox could not be started: {said[-2000:] or code}'
            return record
        deadline = time.monotonic() + limit['seconds']
        steps = [('copy the source into the work area', f'cp -R {SOURCE}/. {WORK}/')] + [(c, c) for c in commands]
        for index, (label, script) in enumerate(steps):
            started = time.monotonic()
            code, output = _exec(name, ['sh', '-c', script], deadline - started)
            hit = 'time' if code is None else _limit_hit(name, failed=code != 0)
            if index:  # the copy is the toolkit's own step: it is recorded only when it fails
                record['commands'].append({'exit_code': code, 'limit': hit, 'output': output[-4000:],
                                           'seconds': round(time.monotonic() - started, 3)})
            if code != 0 or hit:
                what = 'the copy of the source into the work area' if not index else f'build command {index}'
                record['problem'] = (f'{what} ran into the {hit} limit' + (' and was ended' if code is None else '')
                                     if hit else f'{what} failed with exit code {code}')
                if not index:
                    record['problem'] += f': {output[-2000:]}'
                return record
        return record
    finally:
        _docker(['kill', name])
        _docker(['rm', '-f', name])
        code, listed = _docker(['ps', '-a', '--filter', f'name=^{re.escape(name)}$', '--format', '{{.Names}}'])
        record['removed'] = code == 0 and not listed
