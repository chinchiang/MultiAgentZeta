"""The observer, tested through document_row_state(env, marker).

Fast tests only: they check how the observer reports a read it could not make. Reads
against a real stack are covered by the environment tests in test_e1 and test_scan.
"""
import os
import tempfile
import unittest
from pathlib import Path

from toolkit import e1, observer


def unreachable_env():
    """An environment whose observer role is set but whose stack is not running."""
    return e1.Environment(project_dir=Path('.'), project_id='maz-no-stack', recipe={}, cli='',
                          observer={'role': 'maz_observer', 'password': 'unused', 'host': 'localhost'})


class ObservationToolUnavailable(unittest.TestCase):
    """TK-IDN-009: an observation that cannot be made is a failed observation, never a pass."""

    # TK-IDN-009
    def test_missing_container_tool_is_a_failed_observation(self):
        with tempfile.TemporaryDirectory() as empty:
            saved = os.environ['PATH']
            os.environ['PATH'] = empty  # no docker executable can be found
            try:
                with self.assertRaises(observer.ObservationFailed):
                    observer.document_row_state(unreachable_env(), 'MARK-A-ALICE-PRIVATE')
            finally:
                os.environ['PATH'] = saved


class UnreadableObservation(unittest.TestCase):
    """TK-IDN-009: output the observer cannot read is a failed observation, never a pass.

    A stand-in `docker` on PATH prints the output; this checks only how a failed read is
    reported, never a pass or fail judgement (CODING_STANDARDS.md rule 12)."""

    def observe_with_tool_output(self, script):
        with tempfile.TemporaryDirectory() as d:
            tool = Path(d) / 'docker'
            tool.write_text('#!/bin/sh\n' + script + '\n', encoding='utf-8')
            tool.chmod(0o755)
            saved = os.environ['PATH']
            os.environ['PATH'] = d
            try:
                return observer.document_row_state(unreachable_env(), 'MARK-A-ALICE-PRIVATE')
            finally:
                os.environ['PATH'] = saved

    def test_output_that_is_not_text_is_a_failed_observation(self):
        with self.assertRaises(observer.ObservationFailed):
            self.observe_with_tool_output(r"printf '\377\376\375'")

    def test_output_in_an_unexpected_shape_is_a_failed_observation(self):
        with self.assertRaises(observer.ObservationFailed):
            self.observe_with_tool_output("echo 'not-a-count'")


class ThePasswordIsRedactedInEveryForm(unittest.TestCase):
    """TK-IDN-005: what a container of the application under test says is reported without the observer's
    password, whatever form it is written in, and during a fault that put another password in its place."""
    PASSWORD = 'p@ss w0rd/real'

    def env(self):
        return type('Env', (), {'observer': {'password': self.PASSWORD, 'host': 'h', 'role': 'r'}})()

    def test_the_password_as_it_is_url_encoded_and_json_escaped(self):
        import json
        import urllib.parse
        env = self.env()
        for written in (self.PASSWORD, urllib.parse.quote(self.PASSWORD, safe=''), urllib.parse.quote(self.PASSWORD),
                        urllib.parse.quote_plus(self.PASSWORD), json.dumps(self.PASSWORD)[1:-1],
                        json.dumps(self.PASSWORD)[1:-1].replace('/', '\\/')):
            with self.subTest(written=written):
                said = observer._without_password(f'connect to r:{written}@h failed', env.observer)
                self.assertEqual(said, f'connect to r:{observer.REDACTED}@h failed')

    def test_the_real_password_is_redacted_while_a_fault_has_put_a_wrong_one_in_its_place(self):
        env = self.env()
        restore = observer.inject(env, 'observer-unavailable')
        wrong = env.observer['password']
        self.assertNotEqual(wrong, self.PASSWORD)
        for password in (self.PASSWORD, wrong):
            with self.subTest(password=password):
                self.assertNotIn(password, observer._without_password(f'rejected {password}', env.observer))
        restore()
        self.assertEqual((env.observer['password'], env.observer['earlier_passwords']), (self.PASSWORD, []))


class HowTheObserverAsks(unittest.TestCase):
    """#111: how the template's reads are issued. Whether they see what they must is checked on a real database by
    test_e1.ObserverDigestEnv (CODING_STANDARDS.md rule 12)."""

    def calls(self):
        import subprocess
        seen = []

        class Recording:
            @staticmethod
            def docker_exec(container, command, env=None, stdin=None, timeout=60):
                seen.append((command, env))
                out = '1\tabc\n' if 'count(' in command[-1] else ''
                return subprocess.CompletedProcess(command, 0, out, '')
        observer.document_row_state(unreachable_env(), 'MARK-A-ALICE-PRIVATE', transport=Recording)
        self.assertEqual(len(seen), 2)
        return seen

    def test_the_session_sees_only_pg_catalog_and_reads_no_startup_file(self):
        for command, env in self.calls():
            self.assertIn('-X', command)
            self.assertEqual(env['PGOPTIONS'], '-c search_path=pg_catalog')
            self.assertEqual(env['PGPASSWORD'], 'unused')

    def test_rows_are_encoded_without_concatenation(self):
        # `||` turns a row with a NULL column into NULL and loses the column boundaries; a JSON array keeps both
        for command, _ in self.calls():
            self.assertNotIn('||', command[-1])
            self.assertIn('pg_catalog.jsonb_build_array(', command[-1])
            self.assertIn('pg_catalog.md5(', command[-1])

    def test_marker_rejects_trailing_newline(self):
        with self.assertRaises(observer.ObservationFailed):
            observer.document_row_state(unreachable_env(), 'MARK-A-ALICE-PRIVATE\n')
