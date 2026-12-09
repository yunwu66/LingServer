import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "lingserver-v2"))
from workspace import Workspace

class ReadCompatibility(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Workspace(Path(self.tmp.name) / "test.sqlite3")
        module = ast.parse((ROOT / "lingserver-v2" / "server.py").read_text())
        node = next(n for n in ast.walk(module) if isinstance(n, ast.FunctionDef) and n.name == "workspace_read_text")
        node.decorator_list = []
        self.granted = True
        def require(scope):
            if not self.granted:
                raise PermissionError("missing scope")
            return "test"
        ns = {"workspace": self.workspace, "require": require, "OBSERVE": "observe", "json": json}
        exec(compile(ast.Module(body=[node], type_ignores=[]), "<adapter>", "exec"), ns)
        self.read = ns["workspace_read_text"]

    def test_unicode(self):
        self.workspace.create("test", "demo.txt", "绫月\\n💜")
        self.assertEqual(json.loads(self.read("demo.txt")["text"]), self.workspace.read("demo.txt"))

    def test_empty(self):
        self.workspace.create("test", "empty.txt", "")
        self.assertEqual(json.loads(self.read("empty.txt")["text"])["content"], "")

    def test_revision(self):
        self.workspace.create("test", "demo.txt", "first")
        self.workspace.write("test", "demo.txt", "second", 1)
        self.assertEqual(json.loads(self.read("demo.txt")["text"])["revision"], 2)

    def test_missing(self):
        with self.assertRaises(ValueError):
            self.read("missing.txt")

    def test_traversal(self):
        with self.assertRaises(ValueError):
            self.read("../demo.txt")

    def test_permission(self):
        self.granted = False
        with self.assertRaises(PermissionError):
            self.read("demo.txt")
