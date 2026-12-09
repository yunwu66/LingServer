"""LingHub routing POC. No public listener, no credentials, no production calls."""
import unittest
from dataclasses import dataclass

@dataclass(frozen=True)
class Tool:
    backend: str
    remote_name: str
    required_scope: str

TOOLS = {
    "server_health": Tool("server", "v2_health", "server:observe"),
    "bili_status": Tool("bili", "bili_status", "bili:observe"),
    "desktop_status": Tool("desktop", "desktop_status", "desktop:observe"),
}

class Hub:
    def __init__(self, adapters):
        self.adapters = dict(adapters)

    def list_tools(self, scopes):
        return sorted(name for name, spec in TOOLS.items()
                      if spec.required_scope in scopes)

    def call(self, name, arguments, scopes):
        spec = TOOLS.get(name)
        if spec is None or spec.required_scope not in scopes:
            raise PermissionError("tool unavailable")
        if arguments != {}:
            raise ValueError("this proof of concept accepts no arguments")
        return self.adapters[spec.backend](spec.remote_name, arguments)

class HubTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def adapter(backend):
            def invoke(name, arguments):
                self.calls.append((backend, name, arguments))
                return {"ok": True, "backend": backend}
            return invoke
        self.hub = Hub({b: adapter(b) for b in ("server", "bili", "desktop")})
        self.scopes = {"server:observe", "bili:observe", "desktop:observe"}

    def test_one_catalog_three_backends(self):
        self.assertEqual(len(self.hub.list_tools(self.scopes)), 3)
        for name in self.hub.list_tools(self.scopes):
            self.assertTrue(self.hub.call(name, {}, self.scopes)["ok"])
        self.assertEqual({x[0] for x in self.calls}, {"server", "bili", "desktop"})

    def test_partial_grant(self):
        self.assertEqual(self.hub.list_tools({"bili:observe"}), ["bili_status"])
        with self.assertRaises(PermissionError):
            self.hub.call("desktop_status", {}, {"bili:observe"})
        self.assertEqual(self.calls, [])

    def test_unknown_tool_and_empty_grant(self):
        for name in ("desktop_status", "arbitrary_proxy"):
            with self.assertRaises(PermissionError):
                self.hub.call(name, {}, set())
        self.assertEqual(self.calls, [])

    def test_no_backend_override(self):
        with self.assertRaises(ValueError):
            self.hub.call("bili_status", {"backend": "desktop"}, self.scopes)
        self.assertEqual(self.calls, [])

if __name__ == "__main__":
    unittest.main()
