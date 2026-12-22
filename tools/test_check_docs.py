"""Ensure the docs consistency gate rejects missing actions and README drift."""
import runpy
from pathlib import Path
import unittest

check = runpy.run_path(str(Path(__file__).with_name("check-docs.py")))
ROOT, verify = check["ROOT"], check["verify"]

class DocsGate(unittest.TestCase):
    def setUp(self):
        self.readmes = {n:(ROOT/n).read_text() for n in ("README.md", "README.ru.md")}
        self.contract = (ROOT/"core/src/contract.rs").read_text()
        self.api = (ROOT/"docs/api/index.md").read_text()

    def test_current_reference(self):
        self.assertGreater(verify(self.readmes,self.contract,self.api),0)

    def test_missing_or_duplicate_action(self):
        row = next(l for l in self.api.splitlines() if l.startswith("| `package_assess` |"))
        with self.assertRaises(ValueError):
            verify(self.readmes,self.contract,self.api.replace(row,""))
        with self.assertRaises(ValueError):
            verify(self.readmes,self.contract,self.api+"\n"+row)

    def test_readme_drift(self):
        self.readmes["README.ru.md"] = self.readmes["README.ru.md"].replace("cargo fmt","cargo fix",1)
        with self.assertRaises(ValueError):
            verify(self.readmes,self.contract,self.api)

if __name__ == "__main__":
    unittest.main()
