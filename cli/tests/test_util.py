import unittest

from cypqcready.util import fnv1a32, slugify, truncate, uuid_from_hash


class TestFnv1a32(unittest.TestCase):
    """Golden vectors cross-checked against console/js/core.js (parity)."""

    def test_empty(self):
        self.assertEqual(fnv1a32(""), "811c9dc5")

    def test_hello(self):
        self.assertEqual(fnv1a32("hello"), "4f9f2cab")

    def test_unicode(self):
        self.assertEqual(fnv1a32("CyPQCReady ✓"), "d5467e0d")

    def test_stability(self):
        self.assertEqual(fnv1a32("a" * 10000), fnv1a32("a" * 10000))
        self.assertNotEqual(fnv1a32("a"), fnv1a32("b"))


class TestUuidFromHash(unittest.TestCase):
    def test_format_and_determinism(self):
        u = uuid_from_hash("0b57c4f4")
        self.assertEqual(u, "0b57c4f4-0b57-54f4-8b57-c4f40b57c4f4")
        self.assertEqual(uuid_from_hash("0b57c4f4"), u)

    def test_varies_by_input(self):
        self.assertNotEqual(uuid_from_hash("00000000"), uuid_from_hash("00000001"))


class TestSlugify(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(slugify("ML-KEM-768 (FIPS 203)"), "ml-kem-768-fips-203")

    def test_empty_falls_back(self):
        self.assertEqual(slugify("///"), "asset")

    def test_pseudo_asset_ids(self):
        self.assertEqual(slugify("@certificate"), "certificate")


class TestTruncate(unittest.TestCase):
    def test_noop(self):
        self.assertEqual(truncate("abc", 10), "abc")

    def test_ellipsis(self):
        self.assertEqual(len(truncate("abcdefgh", 5)), 5)
        self.assertTrue(truncate("abcdefgh", 5).endswith("…"))


if __name__ == "__main__":
    unittest.main()
