"""Signatures of control-zone records (#215, 〈定義：測試授權紀錄〉 簽章): toolkit.signature.verify() with real
ssh-keygen and keys made for the test; the allowed signers are the ones toolkit/tests/signing.py puts in place."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from toolkit import control, signature
from toolkit.tests import signing


class ARecordSignedByTheOwner(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / 'authorization.json'
        self.path.write_text('{"schema_version": "1"}\n', encoding='utf-8')
        self.digest = control.file_digest(self.path)

    def verify(self, namespace=signature.AUTHORIZATION, principal=signing.OWNER, digest=None):
        return signature.verify(self.path, digest or self.digest, namespace, principal)

    def refused(self, expect, **options):
        with self.assertRaises(signature.SignatureUnusable) as caught:
            self.verify(**options)
        self.assertIn(expect, str(caught.exception))

    def test_a_signature_by_a_trusted_key_gives_the_principal_and_the_key_fingerprint(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        said = self.verify()
        self.assertEqual(said['principal'], signing.OWNER)
        self.assertRegex(said['key_fingerprint'], r'^SHA256:[A-Za-z0-9+/]{43}$')

    def test_a_record_without_a_signature_is_refused(self):
        self.refused('has no signature')

    def test_a_signature_by_a_key_the_trusted_signers_do_not_list_is_refused(self):
        other, _ = signing.new_key('someone-else')
        signing.sign(self.path, signature.AUTHORIZATION, key=other)
        self.refused('is not a signature of app-owner')

    def test_a_signature_by_the_owner_for_another_principal_is_refused(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        self.refused('is not a signature of the-operator', principal='the-operator')

    def test_a_signature_for_another_purpose_is_refused(self):
        signing.sign(self.path, signature.CONFIRMATION_LIST)  # a list's signature does not authorize
        self.refused('is not a signature of app-owner')

    def test_a_record_changed_after_it_was_signed_is_refused(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        self.path.write_text('{"schema_version": "1", "extra": true}\n', encoding='utf-8')
        self.refused('does not match its digest', digest=self.digest)
        self.refused('is not a signature of app-owner', digest=control.file_digest(self.path))

    def test_a_signature_file_past_the_limit_is_refused(self):
        Path(str(self.path) + '.sig').write_bytes(b'x' * (signature.LIMIT + 1))
        self.refused('is larger than')

    def test_a_signature_that_is_no_regular_file_is_refused_without_waiting_on_it(self):
        import os
        os.mkfifo(str(self.path) + '.sig')  # opened without O_NONBLOCK, this would wait for a writer forever
        self.refused('is not a regular file')

    def test_an_owner_no_key_can_be_listed_for_is_refused_not_raised(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        for name in ('a\x00b', 'a\nb', ' ', ''):
            with self.subTest(name=name):
                self.refused('is no name a key can be listed for', principal=name)

    def test_ssh_keygen_that_cannot_tell_is_a_refusal_not_an_exception(self):
        import subprocess
        signing.sign(self.path, signature.AUTHORIZATION)
        for raised in (FileNotFoundError(2, 'No such file or directory'), subprocess.TimeoutExpired('ssh-keygen', 10)):
            with self.subTest(raised=type(raised).__name__), mock.patch.object(signature.subprocess, 'run',
                                                                              side_effect=raised):
                self.refused('could not verify the signature')

    def test_ssh_keygen_gets_the_restricted_environment_of_a_child_process(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        run = signature.subprocess.run
        seen = {}
        def spy(*args, **kw):
            seen.update(kw)
            return run(*args, **kw)
        with mock.patch.dict('os.environ', {'MAZ_TEST_API_KEY': 'sk-ant-api03-' + 'x' * 40}), \
                mock.patch.object(signature.subprocess, 'run', spy):
            self.verify()
        self.assertNotIn('MAZ_TEST_API_KEY', seen['env'])  # TK-IDN-005

    def test_a_missing_trusted_signers_file_is_named(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        with mock.patch.object(signature, 'TRUSTED_SIGNERS', Path(self.path.parent / 'gone')):
            self.refused('trusted signers file')

    def test_the_result_names_the_digest_the_signature_covers(self):
        signing.sign(self.path, signature.AUTHORIZATION)
        self.assertEqual(self.verify()['digest'], self.digest)

    def test_only_the_trusted_signers_file_of_the_repository_is_read_by_default(self):
        self.assertEqual(signature.REPOSITORY_SIGNERS, Path(signature.__file__).with_name('trusted-signers'))
        self.assertTrue(signature.REPOSITORY_SIGNERS.is_file())
        signing.sign(self.path, signature.AUTHORIZATION)
        with mock.patch.object(signature, 'TRUSTED_SIGNERS', signature.REPOSITORY_SIGNERS):
            self.refused('is not a signature of app-owner')  # the test key is not in the repository's file


if __name__ == '__main__':
    unittest.main()
