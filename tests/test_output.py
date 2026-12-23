"""Report replacement tests use only disposable files."""
from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from wta.cli import main, write_report
from wta.parser import InputError


class ReportReplacement(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dest = self.root / "result.json"
        self.dest.write_bytes(b"previous")

    def assert_preserved(self):
        self.assertEqual(self.dest.read_bytes(), b"previous")
        self.assertEqual(list(self.root.iterdir()), [self.dest])

    def test_encoding_failure_preserves_the_last_report(self):
        with self.assertRaises(UnicodeEncodeError):
            write_report(self.dest, "unfinished\ud800", force=True)
        self.assert_preserved()

    def test_failed_replace_leaves_no_staged_file(self):
        with patch("wta.cli.os.replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                write_report(self.dest, "new", force=True)
        self.assert_preserved()

    def test_force_respects_denied_write_access(self):
        with patch("wta.cli.os.access", return_value=False):
            with self.assertRaises(PermissionError):
                write_report(self.dest, "new", force=True)
        self.assert_preserved()

    def test_failed_first_publication_leaves_no_output(self):
        new = self.root / "first.json"
        with patch("wta.cli.os.replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                write_report(new, "new", force=True)
        self.assert_preserved()

    def test_sync_failure_preserves_the_last_report(self):
        with patch("wta.cli.os.fsync", side_effect=OSError):
            with self.assertRaises(OSError):
                write_report(self.dest, "new", force=True)
        self.assert_preserved()

    def test_cli_reports_io_failure_for_every_output_format(self):
        example = Path(__file__).parents[1] / "examples/hardened"
        for fmt in ("text", "json", "html", "sarif"):
            with self.subTest(fmt=fmt), redirect_stderr(io.StringIO()) as errors:
                with patch("wta.cli.os.replace", side_effect=OSError("private detail")):
                    code = main([str(example), "--format", fmt, "-o", str(self.dest), "--force"])
                self.assertEqual(code, 2)
                self.assertEqual(errors.getvalue(), "workflow-trust: OSError\n")
                self.assert_preserved()

    def test_replacement_does_not_change_other_hard_links(self):
        alias = self.root / "archive"
        os.link(self.dest, alias)
        write_report(self.dest, "new", force=True)
        self.assertEqual(alias.read_bytes(), b"previous")
        self.assertEqual(self.dest.read_bytes(), b"new")
        self.assertFalse(os.path.samefile(self.dest, alias))

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_replacement_does_not_inherit_broad_permissions(self):
        self.dest.chmod(0o644)
        write_report(self.dest, "new", force=True)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode) & 0o077, 0)

    def test_reader_sees_the_old_file_until_publication(self):
        replace = os.replace

        def publish(src, dst):
            self.assertEqual(Path(src).parent, self.dest.parent)
            self.assertEqual(self.dest.read_bytes(), b"previous")
            self.assertEqual(Path(src).read_text(encoding="utf-8"), "résumé\n")
            replace(src, dst)

        with patch("wta.cli.os.replace", side_effect=publish) as commit:
            write_report(str(self.dest), "résumé\n", force=True)
        commit.assert_called_once()
        self.assertEqual(self.dest.read_text(encoding="utf-8"), "résumé\n")
        self.assertEqual(list(self.root.iterdir()), [self.dest])

    def test_force_can_create_a_missing_report(self):
        new = self.root / "first.json"
        write_report(new, "{}", force=True)
        self.assertEqual(new.read_bytes(), b"{}")

    def test_force_rejects_a_directory(self):
        with self.assertRaises((InputError, IsADirectoryError)):
            write_report(self.root, "ignored", force=True)
        self.assert_preserved()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a named pipe")
    def test_force_leaves_special_files_alone(self):
        pipe = self.root / "events"
        os.mkfifo(pipe)
        with self.assertRaises((InputError, OSError)):
            write_report(pipe, "ignored", force=True)
        self.assertTrue(stat.S_ISFIFO(pipe.lstat().st_mode))
