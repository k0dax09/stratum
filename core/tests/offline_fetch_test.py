import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'deploy/rpm/offline-fetch.py'
SUCCESS = 'STRATUM_OFFLINE_PLAN_EXIT=0\n'
URI = 'http://ftp.altlinux.org/pub/distributions/ALTLinux/p11/branch/x86_64/RPMS.classic/a-1-alt1.x86_64.rpm'
HASH = 'ab' * 64

def load():
    spec = importlib.util.spec_from_file_location('offline_fetch', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class OfflineFetch(unittest.TestCase):
    def test_parse_official_p11(self):
        m = load()
        rows = m.parse_plan(f"[ 1.0] offline-plan[42]: '{URI}' a.rpm 5 BLAKE2b:{HASH}\n" + SUCCESS)
        self.assertEqual(rows, [(URI.replace('http:', 'https:'), 'a-1-alt1.x86_64.rpm', 5, 'BLAKE2b', HASH)])

    def test_reject_untrusted_or_other_branch(self):
        m = load()
        for uri in [URI.replace('ftp.altlinux.org', 'example.invalid'), URI.replace('/p11/', '/sisyphus/')]:
            with self.assertRaises(ValueError):
                m.parse_plan(f"'{uri}' a.rpm 5 BLAKE2b:{HASH}\n" + SUCCESS)

    def test_reject_partial_plan(self):
        m = load()
        with self.assertRaises(ValueError):
            m.parse_plan(f"'{URI}' a.rpm 5 BLAKE2b:{HASH}\n")

    def test_hash_verification(self):
        m = load()
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'fixture.rpm'
            p.write_bytes(b'abc')
            import hashlib
            self.assertTrue(m.verify(p, 3, 'BLAKE2b', hashlib.blake2b(b'abc').hexdigest()))
            self.assertFalse(m.verify(p, 3, 'BLAKE2b', HASH))
            self.assertFalse(m.verify(p, 4, 'BLAKE2b', hashlib.blake2b(b'abc').hexdigest()))

if __name__ == '__main__':
    unittest.main()
