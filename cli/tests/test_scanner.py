import tempfile
import unittest
from pathlib import Path

from cypqcready import load_registry, load_rules
from cypqcready.engine import Engine


def make_engine() -> Engine:
    return Engine(load_registry(), load_rules())


class TestScanRoot(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, rel: str, content: str):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_scans_known_extensions(self):
        self._write("a.py", "hashlib.md5(x)\n")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["filesScanned"], 1)
        self.assertTrue(any(f["ruleId"] == "CQR-MD5" for f in findings))

    def test_skips_unknown_extensions(self):
        self._write("doc.md", "# md5 mention in docs\n")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["filesScanned"], 0)
        self.assertEqual(stats["filesSkipped"], 1)
        self.assertEqual(stats["skippedExts"].get("md"), 1)
        self.assertEqual(findings, [])

    def test_skips_files_without_extension(self):
        self._write("Makefile-ish", "md5\n")
        _, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["skippedExts"].get("<none>"), 1)

    def test_skips_binary_files(self):
        (self.root / "blob.py").write_bytes(
            b"\x00\x01\x02" + b"md5" * 100 + b"\x00")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["binaryFiles"], 1)
        self.assertEqual(findings, [])

    def test_excludes_directories(self):
        self._write("node_modules/pkg/x.js", "RSA.generate(2048)")
        self._write("node_modules/.yml", "md5")
        self._write("keep/app.py", "hashlib.md5(x)\n")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["filesScanned"], 1)
        self.assertEqual(len([f for f in findings
                              if f["file"] == "keep/app.py"]), 1)

    def test_excludes_git_and_venv_dotdirs(self):
        # .git and .venv end with a slash in defaultExcludes -> dir bucket
        self._write(".git/hooks/pre-commit", "md5\n")
        self._write(".venv/lib/x.py", "md5\n")
        self._write("src/app.py", "hashlib.md5(x)\n")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["filesScanned"], 1)
        self.assertEqual({f["file"] for f in findings}, {"src/app.py"})

    def test_suffix_exclude(self):
        self._write("app.min.js", "RSA.generate(2048)")
        self._write("app.js", "RSA.generate(2048)")
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(stats["filesScanned"], 1)
        self.assertEqual({f["file"] for f in findings}, {"app.js"})

    def test_custom_exclude(self):
        self._write("vendor/lib.py", "md5\n")
        self._write("app.py", "md5\n")
        findings, stats = self.eng.scan_root(str(self.root), excludes=["vendor"])
        self.assertEqual(stats["filesScanned"], 1)

    def test_single_file_mode(self):
        self._write("svc.py", "rsa.generate_private_key(65537, 2048)\n")
        findings, stats = self.eng.scan_root(str(self.root / "svc.py"))
        self.assertEqual(stats["filesScanned"], 1)
        self.assertTrue(any(f["ruleId"] == "CQR-RSA-USE" for f in findings))
        # paths in single-file mode are basenames
        self.assertEqual(findings[0]["file"], "svc.py")

    def test_missing_root_file_mode(self):
        findings, stats = self.eng.scan_root(str(self.root / "nope.py"))
        self.assertEqual(stats["filesSkipped"], 1)
        self.assertEqual(findings, [])

    def test_nested_paths_posix_relative(self):
        self._write("deep/nest/dir/x.java", 'MessageDigest.getInstance("MD5");\n')
        findings, stats = self.eng.scan_root(str(self.root))
        self.assertEqual(findings[0]["file"], "deep/nest/dir/x.java")

    def test_config_kind_runs_analyzers(self):
        self._write("nginx.conf", "ssl_protocols SSLv3 TLSv1;\n")
        findings, _ = self.eng.scan_root(str(self.root))
        self.assertTrue(any(f["ruleId"] == "CQR-NGX-PROTO"
                            and f["severity"] == "critical" for f in findings))


if __name__ == "__main__":
    unittest.main()
