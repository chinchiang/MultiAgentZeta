"""Build sandbox (〈定義：建置沙盒〉, TK-SBX-001..005, TK-SBX-007, TK-SBX-008), tested through its interface:
limits() and run().

Fast tests replace Docker. Environment tests (class names ending in Env) run real containers from the build
image the support matrix pins and are skipped unless MAZ_ENV_TESTS=1.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from toolkit import e1, sandbox

ENV_TESTS = os.environ.get('MAZ_ENV_TESTS') == '1'
needs_env = unittest.skipUnless(ENV_TESTS, 'environment test: set MAZ_ENV_TESTS=1 (runs real containers)')
NAME = 'maz_build_maz-sandbox-test'


class Limits(unittest.TestCase):
    """TK-SBX-003: a recipe may ask for less or more than the defaults, never for more than a build may have."""

    def test_a_recipe_that_asks_for_nothing_gets_the_defaults(self):
        for resources in ({}, {'memory_gb': 4}, {'build': {}}):
            with self.subTest(resources=resources):
                self.assertEqual(sandbox.limits(resources), (sandbox.DEFAULT, None))
        self.assertEqual(sandbox.DEFAULT, {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024, 'seconds': 600})

    def test_a_recipe_sets_the_limits_it_names_and_keeps_the_others(self):
        found, problem = sandbox.limits({'build': {'memory_mb': 4096, 'seconds': 60, 'cpus': 0.5}})
        self.assertIsNone(problem)
        self.assertEqual(found, {'cpus': 0.5, 'memory_mb': 4096, 'pids': 256, 'disk_mb': 1024, 'seconds': 60})

    def test_every_limit_has_a_most_and_the_most_itself_is_allowed(self):
        self.assertEqual(sandbox.MAXIMUM, {'cpus': 4, 'memory_mb': 8192, 'pids': 1024, 'disk_mb': 4096, 'seconds': 3600})
        for name, most in sandbox.MAXIMUM.items():
            with self.subTest(name=name):
                self.assertIsNone(sandbox.limits({'build': {name: most, 'memory_mb': 8192}})[1])
                above = most + 1
                found, problem = sandbox.limits({'build': {'memory_mb': 8192, name: above}})
                self.assertIsNone(found)
                self.assertIn(name, problem)

    def test_what_is_no_positive_number_or_no_known_limit_is_refused(self):
        for build in ({'memory_mb': 0}, {'memory_mb': -1}, {'memory_mb': '512'}, {'memory_mb': True}, {'memory_mb': 1.5},
                      {'pids': None}, {'network': 'host'}, {'privileged': True}, 'x', ['cpus']):
            with self.subTest(build=build):
                found, problem = sandbox.limits({'build': build})
                self.assertIsNone(found)
                self.assertTrue(problem)

    def test_the_work_area_must_be_smaller_than_the_memory_that_holds_it(self):
        for build in ({'disk_mb': 2048}, {'disk_mb': 512, 'memory_mb': 512}):
            with self.subTest(build=build):
                self.assertIn('disk_mb', sandbox.limits({'build': build})[1])


class Docker:
    """A Docker that records what it is asked and answers from a script: `exec_answer(argv)` gives the
    (exit code, output) of a program run in the sandbox."""

    def __init__(self, exec_answer=None, run=(0, 'id'), listed=''):
        self.commands, self.execs = [], []
        self.exec_answer = exec_answer or (lambda argv: (0, ''))
        self.run, self.listed = run, listed

    def docker(self, args, timeout=60):
        self.commands.append(list(args))
        if args[0] == 'info':
            return 0, 'true true true'
        if args[0] == 'run':
            return self.run
        if args[0] == 'ps':
            return 0, self.listed
        if args[0] == 'inspect':
            return 0, 'c0ffee false'
        return 0, ''

    def exec(self, name, argv, timeout):
        self.execs.append((list(argv), timeout))
        return self.exec_answer(argv)

    def events(self, argv, memory=0, pids=0, free='1000'):
        """Answers for the readings of _limit_hit; None for anything else."""
        if argv == ['cat', '/sys/fs/cgroup/memory.events']:
            return 0, f'low 0\nhigh 0\nmax 3\noom 1\noom_kill {memory}\n'
        if argv == ['cat', '/sys/fs/cgroup/pids.events']:
            return 0, f'max {pids}\n'
        if argv[:1] == ['df']:
            return 0, f'Filesystem 1024-blocks Used Available Capacity Mounted on\ntmpfs 8192 8192 {free} 100% /work\n'
        return None


class Run(unittest.TestCase):
    """〈定義：建置沙盒〉 on the commands given to Docker and on the record that comes back."""

    LIMIT = {'cpus': 2, 'memory_mb': 512, 'pids': 64, 'disk_mb': 128, 'seconds': 30}

    def run_build(self, docker, commands=('make',), project='/work/sample'):
        with mock.patch.object(sandbox, '_docker', docker.docker), mock.patch.object(sandbox, '_exec', docker.exec):
            return sandbox.run(Path(project), NAME, 'registry/busybox@sha256:' + 'a' * 64, list(commands), self.LIMIT)

    def started(self, docker):
        return next(c for c in docker.commands if c[0] == 'run')

    def test_the_sandbox_has_no_network_no_privilege_and_only_the_source_read_only(self):
        docker = Docker()
        self.run_build(docker)
        run = self.started(docker)
        for flags in (['--network', 'none'],                          # TK-SBX-004
                      ['--user', '65534:65534'], ['--cap-drop', 'ALL'],  # TK-SBX-002
                      ['--security-opt', 'no-new-privileges'],
                      ['--mount', 'type=bind,source=/work/sample,target=/src,readonly']):
            with self.subTest(flags=flags):
                at = run.index(flags[0])
                self.assertEqual(run[at:at + 2], flags)
        self.assertIn('--read-only', run)
        self.assertEqual(run.count('--mount'), 1)  # TK-SBX-001, TK-SBX-005: nothing else of the host
        text = ' '.join(run)
        for forbidden in ('--privileged', 'docker.sock', '--volume', ' -v ', '--cap-add', '--pid ', '--pid=', '--env-file',
                          'seccomp=unconfined', '--device', str(Path.home())):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)
        self.assertEqual([run[i + 1] for i, a in enumerate(run) if a == '--env'], ['HOME=/work'])  # nothing of this process

    def test_invalid_container_name_is_rejected_without_calling_docker(self):
        docker = Docker()
        with mock.patch.object(sandbox, '_docker', docker.docker), mock.patch.object(sandbox, '_exec', docker.exec):
            rec = sandbox.run(Path('/work/sample'), 'bad$name.*', 'registry/busybox@sha256:' + 'a' * 64, ['make'], self.LIMIT)
        self.assertIn('invalid sandbox container name', rec['problem'])
        self.assertTrue(rec['removed'])
        self.assertEqual(docker.commands, [])

    def test_unconfirmed_controllers_stop_before_any_build_or_removal(self):
        for reply in [(1, 'true true true'), (None, 'timeout'), (0, 'true true'),
                      (0, 'true false true'), (0, 'false true true'), (0, 'true true false')]:
            with self.subTest(reply=reply), mock.patch.object(sandbox, '_docker', return_value=reply) as docker:
                record = sandbox.run(Path('/input'), NAME, 'image', ['make'], self.LIMIT)
                self.assertIn('limits', record['problem'])
                self.assertEqual(record['commands'], [])
                docker.assert_called_once_with(['info', '--format', sandbox.CONTROLLER_FORMAT])

    def test_the_sandbox_carries_every_limit(self):
        docker = Docker()
        record = self.run_build(docker)
        run = self.started(docker)
        for flags in (['--cpus', '2'], ['--memory', '512m'], ['--memory-swap', '512m'], ['--pids-limit', '64']):
            at = run.index(flags[0])
            self.assertEqual(run[at:at + 2], flags)
        tmpfs = run[run.index('--tmpfs') + 1]
        self.assertTrue(tmpfs.startswith('/work:'), tmpfs)
        self.assertIn('size=128m', tmpfs)
        self.assertEqual(run[-1], '90')  # the container ends itself a minute after the time limit at the latest
        self.assertEqual(record['limits'], self.LIMIT)
        for argv, timeout in docker.execs:
            self.assertLessEqual(timeout, 30)

    def test_the_image_is_named_by_its_digest(self):
        docker = Docker()
        record = self.run_build(docker)
        self.assertIn('registry/busybox@sha256:' + 'a' * 64, self.started(docker))
        self.assertEqual(record['image'], 'registry/busybox@sha256:' + 'a' * 64)

    def test_the_commands_run_in_order_after_the_source_is_copied_and_each_is_recorded(self):
        docker = Docker()
        record = self.run_build(docker, ['npm ci --offline', 'npm run build'])
        scripts = [argv[2] for argv, _ in docker.execs if argv[:2] == ['sh', '-c']]
        self.assertEqual(scripts, ['cp -R /src/. /work/', 'npm ci --offline', 'npm run build'])
        self.assertIsNone(record['problem'])
        self.assertEqual([(c['exit_code'], c['limit']) for c in record['commands']], [(0, None), (0, None)])
        self.assertEqual((record['user'], record['network']), ('65534:65534', 'none'))
        self.assertTrue(record['not_covered'])

    def test_pids_exhaustion_is_detected_when_exec_cannot_fork_to_read_cgroup_events(self):
        docker = Docker()

        def answer(argv):
            if argv == ['cat', '/sys/fs/cgroup/memory.events']:
                return 126, 'OCI runtime exec failed: fork/exec: resource temporarily unavailable'
            if argv == ['cat', '/sys/fs/cgroup/pids.events']:
                return 126, 'OCI runtime exec failed: fork/exec: resource temporarily unavailable'
            if argv[:2] == ['sh', '-c'] and argv[2] == 'fork-bomb':
                return 2, 'sh: can\'t fork'
            return 0, ''

        docker.exec_answer = answer
        record = self.run_build(docker, ['fork-bomb'])
        self.assertEqual(record['commands'][0]['limit'], 'pids')
        self.assertIn('pids limit', record['problem'])

    def test_the_build_stops_at_the_first_command_that_fails(self):
        docker = Docker()
        docker.exec_answer = lambda argv: docker.events(argv) or ((3, 'error: no such target') if argv[-1] == 'make' else (0, ''))
        record = self.run_build(docker, ['make', 'make install'])
        self.assertEqual(record['problem'], 'build command 1 failed with exit code 3')
        self.assertEqual(len(record['commands']), 1)
        self.assertEqual(record['commands'][0]['output'], 'error: no such target')
        self.assertFalse(any(argv[-1] == 'make install' for argv, _ in docker.execs))

    def test_a_command_still_running_at_the_time_limit_is_ended_and_recorded(self):
        docker = Docker()
        docker.exec_answer = lambda argv: (None, 'still going') if argv[-1] == 'make' else (0, '')
        record = self.run_build(docker)
        self.assertEqual(record['commands'][0]['exit_code'], None)
        self.assertEqual(record['commands'][0]['limit'], 'time')
        self.assertEqual(record['problem'], 'build command 1 ran into the time limit and was ended')
        self.assertIn(['kill', NAME], docker.commands)

    def test_the_limit_a_command_ran_into_is_read_from_the_container(self):
        for limit, events, code in (('memory', {'memory': 1}, 137), ('pids', {'pids': 4}, 2), ('disk', {'free': '0'}, 1)):
            with self.subTest(limit=limit):
                docker, ran = Docker(), []

                def answer(argv):  # the counters move when the build command runs, not before
                    if argv[-1] == 'make':
                        ran.append(argv)
                        return code, ''
                    return docker.events(argv, **(events if ran else {})) or (0, '')
                docker.exec_answer = answer
                record = self.run_build(docker)
                self.assertEqual(record['commands'][0]['limit'], limit)
                self.assertEqual(record['problem'], f'build command 1 ran into the {limit} limit')

    def test_a_refused_fork_blocks_the_build_even_when_the_command_returned_zero(self):
        docker, ran = Docker(), []

        def answer(argv):
            if argv[-1] == 'make':
                ran.append(argv)
            return docker.events(argv, pids=1 if ran else 0) or (0, '')
        docker.exec_answer = answer
        record = self.run_build(docker)
        self.assertEqual(record['commands'][0], {**record['commands'][0], 'exit_code': 0, 'limit': 'pids'})
        self.assertIn('pids limit', record['problem'])

    def test_a_full_work_area_is_no_finding_of_a_command_that_succeeded(self):
        docker = Docker()
        docker.exec_answer = lambda argv: docker.events(argv, free='0') or (0, '')
        self.assertIsNone(self.run_build(docker)['problem'])

    def test_the_counters_are_read_on_the_host_where_the_host_shows_them(self):
        # No process is needed in a container that has none left to give.
        docker = Docker()
        real_open = open

        def answer(argv):
            if argv[-1] == 'make':  # the counter moves when the build command runs
                Path(self.events_file).write_text('max 7\n', encoding='ascii')
                return 2, ''
            return 0, ''
        docker.exec_answer = answer

        def host(path, *args, **kwargs):
            if str(path) == '/sys/fs/cgroup/system.slice/docker-c0ffee.scope/pids.events':
                return real_open(self.events_file, *args, **kwargs)
            if str(path).startswith('/sys/fs/cgroup/'):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)
        with tempfile.NamedTemporaryFile('w', suffix='.events', delete=False) as f:
            f.write('max 0\n')
        self.events_file = f.name
        self.addCleanup(os.unlink, f.name)
        with mock.patch('builtins.open', host):
            record = self.run_build(docker)
        self.assertEqual(record['commands'][0]['limit'], 'pids')
        self.assertNotIn(['cat', '/sys/fs/cgroup/pids.events'], [argv for argv, _ in docker.execs])

    def test_the_limit_readings_start_no_shell(self):
        # Where the host does not show the counters, one program is started straight in the container.
        docker = Docker()
        docker.exec_answer = lambda argv: docker.events(argv) or ((1, '') if argv[-1] == 'make' else (0, ''))
        self.run_build(docker)
        readings = [argv for argv, _ in docker.execs if argv[0] != 'sh']
        self.assertEqual([r[0] for r in readings], ['cat', 'cat', 'cat', 'cat', 'df'])

    def test_a_source_that_cannot_be_copied_blocks_the_build_before_any_command(self):
        docker = Docker()
        docker.exec_answer = lambda argv: docker.events(argv) or ((1, 'cp: Permission denied') if argv[-1].startswith('cp ') else (0, ''))
        record = self.run_build(docker)
        self.assertIn('copy of the source', record['problem'])
        self.assertIn('Permission denied', record['problem'])
        self.assertEqual(record['commands'], [])

    def test_a_sandbox_that_does_not_start_runs_nothing(self):
        docker = Docker(run=(125, 'docker: Error response from daemon: pull access denied'))
        record = self.run_build(docker)
        self.assertIn('could not be started', record['problem'])
        self.assertIn('pull access denied', record['problem'])
        self.assertEqual(docker.execs, [])

    def test_the_container_is_removed_whatever_happened_and_the_record_says_whether_it_is_gone(self):
        for docker, gone in ((Docker(), True), (Docker(listed=NAME), False), (Docker(run=(125, 'no')), True)):
            with self.subTest(gone=gone):
                record = self.run_build(docker)
                self.assertEqual(docker.commands[-3:-1], [['kill', NAME], ['rm', '-f', NAME]])
                self.assertEqual(record['removed'], gone)

    def test_an_interrupt_during_a_command_still_removes_the_container(self):
        docker = Docker()

        def interrupted(argv):
            raise KeyboardInterrupt
        docker.exec_answer = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.run_build(docker)
        self.assertIn(['rm', '-f', NAME], docker.commands[-3:])

    def test_a_source_path_that_cannot_be_named_in_a_mount_runs_nothing(self):
        docker = Docker()
        record = self.run_build(docker, project='/work/a,b')
        self.assertIn('comma', record['problem'])
        self.assertEqual(docker.commands, [])


class BoundedOutput(unittest.TestCase):
    """The output of a build is untrusted and may have no end: this process keeps the last part only."""

    def test_only_the_end_of_a_long_output_is_kept(self):
        code, output = sandbox._bounded([sys.executable, '-c', 'import sys\nfor i in range(40000): sys.stdout.write("line %07d\\n" % i)'], 60)
        self.assertEqual(code, 0)
        self.assertLessEqual(len(output), sandbox.OUTPUT_KEPT)
        self.assertGreater(len(output), sandbox.OUTPUT_KEPT // 2)
        self.assertTrue(output.endswith('line 0039999\n'))

    def test_a_program_still_running_at_the_timeout_is_killed(self):
        started = time.monotonic()
        code, output = sandbox._bounded([sys.executable, '-c', 'import time\nprint("started", flush=True)\ntime.sleep(60)'], 1)
        self.assertIsNone(code)
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(output, 'started\n')

    def test_standard_error_is_kept_with_the_output_and_the_exit_code_is_returned(self):
        code, output = sandbox._bounded([sys.executable, '-c', 'import sys\nsys.stderr.write("bad\\n")\nsys.exit(7)'], 60)
        self.assertEqual((code, output), (7, 'bad\n'))

    def test_a_program_that_cannot_be_started_is_a_failure_not_an_exception(self):
        self.assertEqual(sandbox._bounded(['/nonexistent/program'], 5)[0], 127)


@needs_env
class SandboxEnv(unittest.TestCase):
    """Negative cases against real containers (TK-SBX-001..005, TK-SBX-007 選型的負向測試紀錄, TK-SBX-008)."""

    @classmethod
    def setUpClass(cls):
        pinned = e1.load_matrix()['build_images']['busybox']
        cls.image = e1.build_runtime(pinned)
        cls.tmp = tempfile.TemporaryDirectory()
        cls.src = Path(cls.tmp.name) / 'project'
        cls.src.mkdir(mode=0o755)
        os.chmod(cls.src, 0o755)
        (cls.src / 'input.txt').write_text('source of the project\n', encoding='utf-8')
        os.chmod(cls.src / 'input.txt', 0o644)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def build(self, commands, **limits):
        limit = {**sandbox.DEFAULT, 'memory_mb': 256, 'disk_mb': 64, 'seconds': 120, **limits}
        record = sandbox.run(self.src, NAME, self.image, commands, limit)
        self.assertTrue(record['removed'], record)
        listed = subprocess.run(['docker', 'ps', '-a', '--format', '{{.Names}}'], capture_output=True, text=True).stdout.split()
        self.assertNotIn(NAME, listed)
        return record

    def refused(self, attempt):
        """A build command that succeeds only when the attempt fails."""
        return f'if {attempt} >/dev/null 2>&1; then echo "NOT REFUSED: {attempt}"; exit 1; fi'

    # TK-ARC-002: the untrusted build has a separate writable area.
    def test_a_build_reads_the_source_and_writes_only_its_work_area(self):
        record = self.build(['cat /src/input.txt', 'test -f /work/input.txt', 'echo built > /work/out && cat /work/out',
                             'pwd', 'id -u'])
        self.assertIsNone(record['problem'], record)
        outputs = [c['output'].strip() for c in record['commands']]
        self.assertEqual(outputs, ['source of the project', '', 'built', '/work', '65534'])
        self.assertEqual(sorted(p.name for p in self.src.iterdir()), ['input.txt'])  # nothing came back to the host
        self.assertEqual((self.src / 'input.txt').read_text(encoding='utf-8'), 'source of the project\n')

    def test_the_read_only_input_and_everything_outside_the_work_area_cannot_be_written(self):
        # TK-SBX-002 唯讀輸入, TK-SBX-005: no rule or evidence of the control area is there to be written.
        toolkit = Path(e1.__file__).resolve().parent
        record = self.build([self.refused(a) for a in (
            'touch /src/new', 'rm /src/input.txt', 'sh -c "echo x >> /src/input.txt"', 'touch /new', 'touch /etc/new',
            'mkdir /tmp/new', f'ls {toolkit}', f'mkdir -p {toolkit}', f'touch {toolkit}/policy.py',
            f'ls {self.src}')])
        self.assertIsNone(record['problem'], record)

    # TK-SBX-007
    def test_nothing_of_the_host_but_the_source_is_mounted(self):
        # TK-SBX-001: no control socket, no home directory, no key or credential of the host.
        record = self.build(["awk '{print $5}' /proc/self/mountinfo",
                             self.refused('ls /var/run/docker.sock'), self.refused('ls /run/docker.sock'),
                             self.refused(f'ls {Path.home()}/.ssh'), self.refused(f'ls {Path.home()}/.aws'),
                             self.refused(f'ls {Path.home()}/.docker')])
        self.assertIsNone(record['problem'], record)
        mounted = record['commands'][0]['output'].split()
        self.assertIn('/src', mounted)
        self.assertIn('/work', mounted)
        docker_made = {'/', '/src', '/work', '/etc/resolv.conf', '/etc/hostname', '/etc/hosts'}
        other = [m for m in mounted if m not in docker_made and not m.startswith(('/proc', '/sys', '/dev'))]
        self.assertEqual(other, [])

    def test_no_variable_of_the_toolkit_process_reaches_the_build(self):
        # TK-SBX-001, TK-IDN-005: a credential in the environment of the control area stays there.
        with mock.patch.dict(os.environ, {'MAZ_SANDBOX_TEST_SECRET': 'leak-me-if-you-can'}):
            record = self.build(['env'])
        self.assertIsNone(record['problem'], record)
        output = record['commands'][0]['output']
        self.assertIn('HOME=/work', output)
        self.assertNotIn('leak-me-if-you-can', output)
        self.assertNotIn('MAZ_', output)
        self.assertNotIn('GITHUB_', output)

    def test_the_build_is_unprivileged_and_cannot_gain_privilege(self):
        # TK-SBX-002
        record = self.build(['id -u', 'id -g',
                             "grep -E '^NoNewPrivs:[[:space:]]*1$' /proc/self/status",
                             "grep -E '^CapEff:[[:space:]]*0+$' /proc/self/status",
                             "grep -E '^CapBnd:[[:space:]]*0+$' /proc/self/status",
                             "grep -E '^Seccomp:[[:space:]]*2$' /proc/self/status",
                             *[self.refused(a) for a in ('chown 0:0 /work', 'mount -t tmpfs none /work', 'su -c true root',
                                                         'mknod /work/null c 1 3', 'hostname other',
                                                         'chroot / true')]])
        self.assertIsNone(record['problem'], record)
        self.assertEqual([c['output'].strip() for c in record['commands'][:2]], ['65534', '65534'])

    def test_the_build_reaches_nothing_outside_by_address_or_by_name(self):
        # TK-SBX-004. The control is the same image on Docker's default network: where that one reaches the
        # outside, the refusals in the sandbox are the sandbox's doing.
        control = subprocess.run(['docker', 'run', '--rm', self.image, 'sh', '-c',
                                  'timeout 10 nc 1.1.1.1 443 </dev/null; [ $? -ne 1 ] && echo OPEN; '
                                  'nslookup example.com >/dev/null 2>&1 && echo RESOLVED'],
                                 capture_output=True, text=True, timeout=180).stdout
        self.assertIn('OPEN', control, 'the host itself reaches nothing: the check below would prove nothing')
        self.assertIn('RESOLVED', control)
        record = self.build(['timeout 10 nc 1.1.1.1 443 </dev/null; echo "code $?"',
                             self.refused('nslookup example.com'),
                             self.refused('wget -q -T 5 -O /dev/null http://1.1.1.1/'),
                             "awk 'NR > 2 {print $1}' /proc/net/dev"])
        self.assertIsNone(record['problem'], record)
        self.assertIn('code 1', record['commands'][0]['output'])
        self.assertEqual(record['commands'][3]['output'].split(), ['lo:'])  # no interface but the loopback

    def test_a_build_over_its_memory_limit_is_ended_and_recorded(self):
        record = self.build(['tail /dev/zero', 'echo never'], memory_mb=64, disk_mb=8)
        self.assertEqual(len(record['commands']), 1, record)
        self.assertEqual(record['commands'][0]['limit'], 'memory', record)
        self.assertNotEqual(record['commands'][0]['exit_code'], 0)
        self.assertIn('memory limit', record['problem'])

    def test_a_build_over_its_process_limit_is_refused_and_recorded(self):
        record = self.build(['i=0; while [ $i -lt 200 ]; do sleep 20 & i=$((i+1)); done; wait', 'echo never'], pids=32)
        self.assertEqual(len(record['commands']), 1, record)
        self.assertEqual(record['commands'][0]['limit'], 'pids', record)
        self.assertIn('pids limit', record['problem'])

    def test_a_build_over_its_disk_limit_is_refused_and_recorded(self):
        record = self.build(['dd if=/dev/zero of=/work/big bs=1M count=64', 'echo never'], memory_mb=128, disk_mb=8)
        self.assertEqual(len(record['commands']), 1, record)
        self.assertEqual(record['commands'][0]['limit'], 'disk', record)
        self.assertNotEqual(record['commands'][0]['exit_code'], 0)
        self.assertIn('disk limit', record['problem'])

    def test_a_build_over_its_time_limit_is_ended_and_recorded(self):
        started = time.monotonic()
        record = self.build(['sleep 300', 'echo never'], seconds=5)
        self.assertLess(time.monotonic() - started, 90)
        self.assertEqual(len(record['commands']), 1, record)
        self.assertEqual((record['commands'][0]['exit_code'], record['commands'][0]['limit']), (None, 'time'), record)
        self.assertIn('time limit', record['problem'])

    def test_the_cpu_and_the_other_limits_are_in_force_inside_the_sandbox(self):
        record = self.build(['cat /sys/fs/cgroup/cpu.max', 'cat /sys/fs/cgroup/memory.max', 'cat /sys/fs/cgroup/pids.max',
                             "df -Pk /work | awk 'NR == 2 {print $2}'"],
                            cpus=0.5, memory_mb=128, pids=48, disk_mb=16)
        self.assertIsNone(record['problem'], record)
        self.assertEqual([c['output'].strip() for c in record['commands']],
                         ['50000 100000', str(128 * 2**20), '48', str(16 * 1024)])

    def test_a_build_that_prints_without_end_does_not_fill_the_control_area(self):
        record = self.build(['yes "a line of build output" | head -c 30000000'])
        self.assertIsNone(record['problem'], record)
        self.assertLessEqual(len(record['commands'][0]['output']), 4000)

    def test_the_record_holds_no_command_text(self):
        record = self.build(['echo SECRET-IN-A-COMMAND >/dev/null'])
        self.assertNotIn('SECRET-IN-A-COMMAND', json.dumps(record))


if __name__ == '__main__':
    unittest.main()
