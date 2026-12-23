"""Bundle evidence must stay inside the bundle directory."""
import os
import tempfile
import unittest
from pathlib import Path

from exaguard.core.collector import Collector


class BundleContainmentTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.bundle = root / "bundle"
        self.bundle.mkdir()
        self.secret = root / "secret.txt"
        self.secret.write_text("SECRET", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def collector(self):
        return Collector(mode="bundle", bundle_dir=str(self.bundle))

    def test_reads_plain_bundle_file(self):
        (self.bundle / "passwd.txt").write_text("root:x:0:0", encoding="utf-8")
        self.assertEqual(self.collector().text("passwd"), "root:x:0:0")

    def test_traversal_key_cannot_escape_bundle(self):
        self.assertEqual(self.collector().text("../secret"), "")

    def test_symlink_cannot_escape_bundle(self):
        try:
            os.symlink(self.secret, self.bundle / "passwd.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not available on this platform/account")
        self.assertEqual(self.collector().text("passwd"), "")


if __name__ == "__main__":
    unittest.main()
