"""Records in the control zone (〈定義：確認清單〉 保存位置, 〈定義：測試授權紀錄〉), tested through toolkit.control.

Fast tests only.
"""
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone
from pathlib import Path

from toolkit import control


class ReadWrite(unittest.TestCase):
    """A record lives outside the sample source and is read only with the digest that references it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = Path(self.tmp.name) / 'project'
        self.source.mkdir()
        self.path = Path(self.tmp.name) / 'control' / 'record.json'
        self.doc = {'schema_version': '1', 'note': '確認'}

    def test_a_written_record_reads_back_with_its_digest(self):
        digest = control.write(self.path, self.doc, self.source)
        self.assertRegex(digest, r'^sha256:[0-9a-f]{64}$')
        self.assertEqual(digest, control.file_digest(self.path))
        self.assertEqual(control.read(self.path, digest, self.source), self.doc)

    def test_a_path_inside_the_sample_source_is_refused(self):
        for path in (self.source / 'record.json', self.source / 'sub' / '..' / 'record.json'):
            with self.subTest(path=str(path)):
                with self.assertRaises(control.RecordUnusable) as cm:
                    control.write(path, self.doc, self.source)
                self.assertIn('inside the sample source', str(cm.exception))
                with self.assertRaises(control.RecordUnusable):
                    control.read(path, 'sha256:' + '0' * 64, self.source)

    def test_a_missing_file_is_not_replaced(self):
        digest = 'sha256:' + 'ab' * 32
        with self.assertRaises(control.RecordUnusable) as cm:
            control.read(self.path, digest, self.source)
        self.assertIn(f'is referenced with digest {digest} but does not exist', str(cm.exception))
        self.assertFalse(self.path.exists())

    def test_a_digest_that_does_not_match_or_an_unreadable_file_is_refused(self):
        control.write(self.path, self.doc, self.source)
        with self.assertRaises(control.RecordUnusable) as cm:
            control.read(self.path, 'sha256:' + '0' * 64, self.source)
        self.assertIn('the ScanManifest says', str(cm.exception))
        self.path.write_text('not json', encoding='utf-8')
        with self.assertRaises(control.RecordUnusable) as cm:
            control.read(self.path, control.file_digest(self.path), self.source)
        self.assertIn('cannot be read', str(cm.exception))

    def test_a_record_read_as_it_is_now_is_unreadable_past_900_levels_of_nesting(self):
        # TK-RUN-001: a fixed limit, so a record reads the same on every Python and stack
        self.path.parent.mkdir()
        self.path.write_text('[' * 900 + ']' * 900, encoding='utf-8')
        doc = control.current(self.path, self.source)
        for _ in range(899):
            doc = doc[0]
        self.assertEqual(doc, [])
        for levels in (901, 100000):
            with self.subTest(levels=levels):
                self.path.write_text('[' * levels + ']' * levels, encoding='utf-8')
                with self.assertRaises(control.RecordUnusable) as cm:
                    control.current(self.path, self.source)
                self.assertIn('cannot be read', str(cm.exception))

    def test_a_record_that_is_there_but_cannot_be_reached_is_unreadable_not_missing(self):
        # 〈定義：JSON 檔的巢狀上限〉: Path.exists() said False in a directory that cannot be searched, and the record
        # was "missing", with the advice to create a new one in its place
        import os
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        digest = control.write(self.path, self.doc, self.source)
        os.chmod(self.path.parent, 0o600)  # readable, not searchable
        try:
            for name, read in (('current', lambda: control.current(self.path, self.source)),
                               ('read', lambda: control.read(self.path, digest, self.source))):
                with self.subTest(name), self.assertRaises(control.RecordUnusable) as cm:
                    read()
                self.assertIn('cannot be read', str(cm.exception))
                self.assertNotIn('does not exist', str(cm.exception))
                self.assertNotIn('create a new', str(cm.exception))
        finally:
            os.chmod(self.path.parent, 0o700)

    def test_an_unreadable_record_names_its_path_once(self):
        self.path.parent.mkdir()
        self.path.write_text('[' * 901 + ']' * 901, encoding='utf-8')
        with self.assertRaises(control.RecordUnusable) as cm:
            control.current(self.path, self.source)
        self.assertEqual(str(cm.exception).count(str(self.path)), 1, str(cm.exception))
        self.assertIn('900', str(cm.exception))

    def test_a_record_without_read_permission_names_its_path_once(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        digest = control.write(self.path, self.doc, self.source)
        os.chmod(self.path, 0)
        self.addCleanup(os.chmod, self.path, 0o644)
        for name, read in (('current', lambda: control.current(self.path, self.source)),
                           ('read', lambda: control.read(self.path, digest, self.source))):
            with self.subTest(name):
                with self.assertRaises(control.RecordUnusable) as cm:
                    read()
                self.assertEqual(str(cm.exception).count(str(self.path)), 1, str(cm.exception))
                self.assertIn('Permission denied', str(cm.exception))

    def test_a_record_read_with_its_digest_is_unreadable_past_900_levels_of_nesting(self):
        self.path.parent.mkdir()
        self.path.write_text('[' * 900 + ']' * 900, encoding='utf-8')
        doc = control.read(self.path, control.file_digest(self.path), self.source)
        for _ in range(899):
            doc = doc[0]
        self.assertEqual(doc, [])
        for levels in (901, 100000):
            with self.subTest(levels=levels):
                self.path.write_text('[' * levels + ']' * levels, encoding='utf-8')
                with self.assertRaises(control.RecordUnusable) as cm:
                    control.read(self.path, control.file_digest(self.path), self.source)
                self.assertIn('cannot be read', str(cm.exception))

    def test_a_file_replaced_after_its_digest_was_checked_is_not_what_is_read(self):
        # #113: the bytes whose digest is checked are the bytes that are parsed; there is no second read in which
        # the file could be swapped for content the digest never covered.
        digest = control.write(self.path, self.doc, self.source)
        target, real_bytes, real_text, reads = self.path, Path.read_bytes, Path.read_text, []

        def swap_after_first_read(read):
            def wrapper(path, *args, **kwargs):
                data = read(path, *args, **kwargs)
                if Path(path) == target:
                    reads.append(read.__name__)
                    if len(reads) == 1:  # someone replaces the file right after the first read
                        target.write_text('{"schema_version": "1", "note": "EVIL"}', encoding='utf-8')
                return data
            return wrapper
        with unittest.mock.patch.object(Path, 'read_bytes', swap_after_first_read(real_bytes)), \
                unittest.mock.patch.object(Path, 'read_text', swap_after_first_read(real_text)):
            got = control.read(self.path, digest, self.source)
        self.assertEqual(got, self.doc)
        self.assertEqual(len(reads), 1)


class UtcTime(unittest.TestCase):
    """The times of control-zone records: ISO 8601 UTC, such as 2027-05-01T00:00:00Z."""

    def test_a_time_is_written_as_utc_whatever_zone_it_is_given_in(self):
        from datetime import timedelta
        for moment in (datetime(2026, 12, 8, 2, 0, tzinfo=timezone.utc),
                       datetime(2026, 12, 8, 10, 0, tzinfo=timezone(timedelta(hours=8))),
                       datetime(2026, 12, 7, 21, 0, tzinfo=timezone(timedelta(hours=-5))),
                       datetime(2026, 12, 8, 2, 0)):  # naive: taken as UTC
            with self.subTest(moment=moment):
                self.assertEqual(control.utc_text(moment), '2026-12-08T02:00:00Z')
                self.assertEqual(control.utc_time(control.utc_text(moment)), datetime(2026, 12, 8, 2, tzinfo=timezone.utc))

    def test_utc_times_are_read_and_anything_else_is_none(self):
        self.assertEqual(control.utc_time('2027-05-01T00:00:00Z'), datetime(2027, 5, 1, tzinfo=timezone.utc))
        self.assertEqual(control.utc_time('2027-05-01T00:00:00.5Z'),
                         datetime(2027, 5, 1, 0, 0, 0, 500000, tzinfo=timezone.utc))
        for value in ('2027-05-01', '2027-05-01T00:00:00+08:00', '2027-02-30T00:00:00Z', 'soon', None, 20270501):
            with self.subTest(value=value):
                self.assertIsNone(control.utc_time(value))


if __name__ == '__main__':
    unittest.main()
