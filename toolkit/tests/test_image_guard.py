"""TK-SUP-002. The CLI cannot select a new image after the local check."""
import json
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

from toolkit import e1, image_guard


class ImageGuard(unittest.TestCase):
    KONG_CMD = ['-c', 'cat > /home/kong/custom_nginx.template && exec ./docker-entrypoint.sh '
                'kong docker-start --nginx-conf /home/kong/custom_nginx.template\nevents {\n    multi_accept on;\n}']

    def test_only_verified_tags_can_create_containers(self):
        path = '/v1.50/containers/create?name=db'
        images = {'repo:tag': 'sha256:' + '1' * 64}
        pinned = image_guard.pinned_request('POST', path, b'{"Image":"repo:tag","Cmd":["run"]}', images)
        self.assertEqual(json.loads(pinned), {'Image': images['repo:tag'], 'Cmd': ['run']})
        for endpoint, body in [(path, b'{"Image":"other:tag"}'), (path, b'null'),
                               ('/v1.50/images/create?fromImage=other', b'')]:
            with self.assertRaises(ValueError):
                image_guard.pinned_request('POST', endpoint, body, images)

    def test_cli_kong_inspection_and_creation_use_the_same_verified_replacement(self):
        pin = e1.load_matrix()['services']['kong']
        cli = image_guard.KONG_CLI_TAG
        self.assertNotEqual(pin['image'], cli)
        verified = 'sha256:' + 'a' * 64
        images = {cli: verified}
        path = '/v1.50/images/' + cli.replace('/', '%2F') + '/json?platform=linux'
        self.assertEqual(image_guard.inspect_path(path, images), f'/v1.50/images/{verified}/json?platform=linux')
        self.assertEqual(image_guard.inspect_path(path, {}), path)
        body = json.dumps({'Image': cli, 'Cmd': self.KONG_CMD, 'Healthcheck': {'Test': ['CMD', 'kong', 'health']}}).encode()
        request = json.loads(image_guard.pinned_request('POST', '/containers/create', body, images))
        self.assertEqual(request['Image'], verified)
        self.assertEqual(request['Cmd'][1].count('/usr/local/kong/custom_nginx.template'), 2)
        self.assertIn('worker_connections 1024;', request['Cmd'][1])
        self.assertNotIn('User', request)
        self.assertEqual(request['Env'], ['KONG_REQUEST_DEBUG=off'])
        self.assertIn("include 'nginx-inject.conf';", request['Cmd'][1])
        for cmd in (None, 1, ['-c', 'other template']):
            with self.assertRaisesRegex(ValueError, 'unexpected Kong'):
                image_guard.pinned_request('POST', '/containers/create',
                                           json.dumps({'Image': cli, 'Cmd': cmd}).encode(), images)
        self.assertEqual(request['Healthcheck'], {'Test': ['CMD', 'kong', 'health'], 'Interval': 5_000_000_000})

    def test_derived_kong_uses_only_the_verified_launcher_for_template_changes(self):
        tag = 'maz-e1-abc.invalid/supabase/kong:2.8.1'
        images = {tag: 'sha256:' + '1' * 64}
        payload = json.dumps({'Image': tag, 'Cmd': self.KONG_CMD, 'Env': ['KONG_REQUEST_DEBUG=on']}).encode()
        created = json.loads(image_guard.pinned_request('POST', '/containers/create', payload, images))
        self.assertEqual(created['Cmd'], self.KONG_CMD)
        self.assertEqual(created['Env'], ['KONG_REQUEST_DEBUG=off'])
        self.assertEqual(created['Image'], images[tag])
        reload_cmd = json.dumps({'Cmd': ['kong', 'reload', '--nginx-conf', image_guard.CLI_TEMPLATE]}).encode()
        self.assertEqual(image_guard.pinned_request('POST', '/containers/supabase_kong_sample/exec',
                                                    reload_cmd, images), reload_cmd)

    def test_reset_reloads_the_same_template_without_changing_other_exec_requests(self):
        endpoint = '/v1.50/containers/supabase_kong_maz-patched/exec'
        body = json.dumps({'Cmd': ['kong', 'reload', '--nginx-conf', image_guard.CLI_TEMPLATE]}).encode()
        result = json.loads(image_guard.pinned_request('POST', endpoint, body, {}))
        self.assertEqual(result['Cmd'], ['kong', 'reload', '--nginx-conf', image_guard.KONG_TEMPLATE])
        db = endpoint.replace('_kong_', '_db_')
        self.assertEqual(image_guard.pinned_request('POST', db, body, {}), body)
        other = body.replace(b'reload', b'check')
        self.assertEqual(image_guard.pinned_request('POST', endpoint, other, {}), other)

    def test_cold_cache_pulls_only_the_pinned_digest_and_maps_each_cli_request(self):
        matrix = e1.load_matrix()
        expected = {}
        responses = []
        for service, pin in matrix['services'].items():
            ref = pin['image'].rsplit(':', 1)[0] + '@' + pin['digest']
            data = {'RepoDigests': [ref], 'Id': pin['digest']}
            responses.extend([CompletedProcess([], 1), CompletedProcess([], 0),
                              CompletedProcess([], 0, json.dumps(data))])
            expected[service] = ref
        with patch.object(e1, '_run', side_effect=responses) as run:
            verified = e1._verified_images(matrix)
        self.assertEqual([c.args[0] for c in run.call_args_list[1::3]],
                         [['docker', 'pull', ref] for ref in expected.values()])
        for service in e1.CLI_CACHE:
            tag = service
            request = image_guard.pinned_request('POST', '/containers/create',
                                                  json.dumps({'Image': tag, 'Cmd': self.KONG_CMD}).encode(), verified)
            self.assertEqual(json.loads(request)['Image'], matrix['services'][service]['digest'])

    def test_repositories_cannot_be_exchanged_between_services(self):
        matrix = e1.load_matrix()
        matrix['services']['db'] = matrix['services']['kong']
        with patch.object(e1, '_run') as run, self.assertRaisesRegex(e1._CommandFailed, 'invalid image pin for db'):
            e1._verified_images(matrix)
        run.assert_not_called()

    def test_start_is_checked_even_for_a_preexisting_container(self):
        for operation in ('start', 'restart', 'unpause'):
            path = f'/v1.50/containers/db/{operation}'
            with self.assertRaisesRegex(ValueError, 'unverified'):
                image_guard.pinned_request('POST', path, b'', {}, lambda name: False)
            self.assertEqual(image_guard.pinned_request('POST', path, b'', {}, lambda name: name == 'db'), b'')

    def test_wrong_repository_digest_or_invalid_inspect_blocks_before_start(self):
        matrix = e1.load_matrix()
        digest = matrix['services']['db']['digest']
        for output in ('null', 'bad', '{}', json.dumps({'RepoDigests': ['other@' + digest], 'Id': digest})):
            with patch.object(e1, '_run', return_value=CompletedProcess([], 0, output)) as run:
                with self.assertRaises(e1._CommandFailed):
                    e1._verified_images(matrix)
                self.assertEqual(run.call_count, 1)

    def test_only_missing_optional_services_receive_not_found_on_reset(self):
        env = e1.Environment(None, 'owned', {}, 'cli', image_ids={'tag': 'verified'})
        for name in ('storage', 'pooler', 'realtime'):
            container = f'supabase_{name}_owned'
            with patch.object(e1, '_run', return_value=CompletedProcess([], 1, '', 'No such container: ' + container)):
                with self.assertRaises(image_guard.AbsentService):
                    e1._verified_start(env, container)
                self.assertFalse(e1._verified_start(env, 'supabase_auth_owned'))
                self.assertFalse(e1._verified_start(env, 'supabase_storage_other'))
            with patch.object(e1, '_run', return_value=CompletedProcess([], 1, '', 'permission denied')):
                self.assertFalse(e1._verified_start(env, container))
            with patch.object(e1, '_run', return_value=CompletedProcess([], 0, 'unexpected')):
                self.assertFalse(e1._verified_start(env, container))

    def test_missing_pins_are_refused(self):
        with self.assertRaises(e1._CommandFailed):
            e1._verified_images({})

    def test_only_the_project_service_with_its_own_image_can_start_by_id(self):
        ids = {service: 'image-' + service for service in e1.CLI_CACHE}
        env = e1.Environment(None, 'owned', {}, 'cli', image_ids=ids)
        for output, expected in [('/supabase_auth_owned image-auth', True), ('/supabase_auth_other image-auth', False),
                                 ('/supabase_auth_owned image-db', False), ('image-auth', False)]:
            with patch.object(e1, '_run', return_value=CompletedProcess([], 0, output)):
                self.assertEqual(e1._verified_start(env, 'container-id'), expected)

    def test_rest_start_checks_runtime_before_allowing_the_cli_to_run_it(self):
        env = e1.Environment(None, 'owned', {}, 'cli', image_ids={'rest': 'verified'})
        identity = CompletedProcess([], 0, '/supabase_rest_owned verified')
        for markers, status, expected in [('LH', 0, True), ('HL', 0, True), ('LH', 1, False),
                                          ('LXH', 0, False), ('LLH', 0, False), ('', 0, False)]:
            with patch.object(e1, '_run', side_effect=[identity, CompletedProcess([], status, markers)]) as run:
                self.assertEqual(e1._verified_start(env, 'container-id'), expected)
                self.assertEqual(run.call_args.args[0][-2:], [e1._REST_RUNTIME_CHECK, 'container-id'])
        with patch.object(e1, '_run', side_effect=[identity, e1._CommandFailed('inspect failed')]):
            self.assertFalse(e1._verified_start(env, 'container-id'))

    def test_pin_requires_a_reviewed_tag_digest_pair(self):
        for field, value in [('image', 'ghcr.io/supabase/postgres:other'), ('digest', 'sha256:' + 'a'*64)]:
            matrix = e1.load_matrix()
            matrix['services']['db'][field] = value
            with patch.object(e1, '_run') as run, self.assertRaisesRegex(e1._CommandFailed, 'unverified image tag'):
                e1._verified_images(matrix)
            run.assert_not_called()

    def test_docker_endpoint_is_bound_before_any_command(self):
        with patch.dict('os.environ', {}, clear=True), patch('subprocess.run') as run:
            e1._run(['docker', 'ps'])
            self.assertEqual(run.call_args.kwargs['env']['DOCKER_HOST'], 'unix:///var/run/docker.sock')
        for setting in ({'DOCKER_CONTEXT': 'other'}, {'DOCKER_HOST': 'unix:///other.sock'}):
            with patch.dict('os.environ', setting), patch.object(e1, '_build') as build:
                with self.assertRaises(e1._Stop):
                    e1._source_build(None, {}, {})
                build.assert_not_called()

    def test_unnamed_auth_migration_is_scoped_to_the_exact_job_project_and_network(self):
        job = 'a' * 64
        env = e1.Environment(None, 'owned', {}, 'cli', image_ids={'auth': 'auth-image'})
        fields = ['/generated', 'auth-image', job, 'owned', env.network]
        for index, replacement in enumerate(['/supabase_db_owned', 'db-image', 'b'*64, 'other', 'other_net', None]):
            actual = fields.copy()
            if replacement:
                actual[index] = replacement
            with patch.object(e1, '_run', return_value=CompletedProcess([], 0, ' '.join(actual))):
                self.assertEqual(e1._verified_start(env, job), replacement is None)

    def test_container_create_injects_limits_and_rejects_unsafe_host_config(self):
        import tempfile
        from pathlib import Path
        images = {'repo:tag': 'sha256:' + '1' * 64}
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / 'proj'
            proj.mkdir()
            (proj / 'ok.sql').write_text('-- ok\n')
            body = json.dumps({'Image': 'repo:tag', 'HostConfig': {'Binds': [f'{proj}/ok.sql:/in:ro']}}).encode()
            created = json.loads(image_guard.pinned_request(
                'POST', '/v1.50/containers/create', body, images,
                host_limits=e1.STACK_LIMITS, project_dir=proj))
            hc = created['HostConfig']
            self.assertEqual(hc['NanoCpus'], e1.STACK_LIMITS['cpus'] * 10**9)
            self.assertEqual(hc['Memory'], e1.STACK_LIMITS['memory_mb'] * 2**20)
            self.assertEqual(hc['MemorySwap'], hc['Memory'])
            self.assertEqual(hc['PidsLimit'], e1.STACK_LIMITS['pids'])
            for bad_hc in (
                {'Privileged': True},
                {'CapAdd': ['SYS_ADMIN']},
                {'Devices': [{'PathOnHost': '/dev/sda'}]},
                {'PidMode': 'host'},
                {'IpcMode': 'host'},
                {'Binds': ['/var/run/docker.sock:/var/run/docker.sock']},
                {'Binds': [f'{d}:/escape:ro']},
                {'Mounts': [{'Type': 'bind', 'Source': '/etc/passwd', 'Target': '/etc/passwd'}]},
            ):
                with self.subTest(bad_hc=bad_hc), self.assertRaises(ValueError):
                    image_guard.pinned_request(
                        'POST', '/v1.50/containers/create',
                        json.dumps({'Image': 'repo:tag', 'HostConfig': bad_hc}).encode(),
                        images, host_limits=e1.STACK_LIMITS, project_dir=proj)
