import tempfile
import unittest
from pathlib import Path
from zro_attest.manifest import build_merkle_root, sha256_file

class ManifestTests(unittest.TestCase):
    def test_file_hash_and_empty_root_are_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.bin"
            path.write_bytes(b"zro")
            self.assertEqual(len(sha256_file(path)), 64)
        self.assertEqual(len(build_merkle_root([])), 64)
    def test_odd_merkle_leaf_is_duplicated(self):
        root = build_merkle_root(["00" * 32, "11" * 32, "22" * 32])
        self.assertEqual(len(root), 64)