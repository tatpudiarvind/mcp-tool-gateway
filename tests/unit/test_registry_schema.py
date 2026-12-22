"""Unit: registry + schema validation boundaries."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from mcp_gateway.registry import Registry, Tool
from mcp_gateway.tools import build_registry

def reg_with(schema, name="t"):
    r = Registry()
    r.register(Tool(name, "d", "read", schema, lambda a: a))
    return r

class TestRegistry(unittest.TestCase):
    def test_duplicate_rejected(self):
        r = reg_with({"type": "object", "properties": {}})
        with self.assertRaises(ValueError):
            r.register(Tool("t", "d", "read", {}, lambda a: a))

    def test_unknown_risk_rejected(self):
        with self.assertRaises(ValueError):
            Registry().register(Tool("t", "d", "critical", {}, lambda a: a))

    def test_get_missing_and_list_sorted(self):
        r = build_registry()
        self.assertIsNone(r.get("nope"))
        self.assertEqual([t.name for t in r.list()],
                         ["create_ticket", "delete_record", "search_docs", "send_email"])

    def test_public_hides_handler(self):
        pub = build_registry().get("search_docs").public()
        self.assertNotIn("handler", pub)
        self.assertEqual(pub["risk"], "read")

class TestSchema(unittest.TestCase):
    SCHEMA = {"type": "object", "required": ["query"], "additionalProperties": False,
              "properties": {"query": {"type": "string", "maxLength": 5},
                             "count": {"type": "integer"},
                             "ratio": {"type": "number"},
                             "flag": {"type": "boolean"},
                             "tags": {"type": "array"},
                             "meta": {"type": "object"}}}
    def errors(self, args):
        r = reg_with(self.SCHEMA)
        return r.validate_args(r.get("t"), args)

    def test_valid_minimal_and_full(self):
        self.assertEqual(self.errors({"query": "abc"}), [])
        self.assertEqual(self.errors({"query": "abcde", "count": 3, "ratio": 1.5,
                                      "flag": True, "tags": [], "meta": {}}), [])

    def test_required_missing_empty_none(self):
        for args in ({}, {"query": ""}, {"query": None}):
            self.assertTrue(self.errors(args))

    def test_wrong_types(self):
        for args in ({"query": 5}, {"query": "a", "count": "3"},
                     {"query": "a", "count": 1.5}, {"query": "a", "flag": "yes"},
                     {"query": "a", "tags": "x"}, {"query": "a", "meta": []}):
            with self.subTest(args=args):
                self.assertTrue(self.errors(args))

    def test_bool_is_not_integer_or_number(self):
        self.assertTrue(self.errors({"query": "a", "count": True}))
        self.assertTrue(self.errors({"query": "a", "ratio": False}))

    def test_int_is_valid_number(self):
        self.assertEqual(self.errors({"query": "a", "ratio": 2}), [])

    def test_max_length_boundary(self):
        self.assertEqual(self.errors({"query": "12345"}), [])
        self.assertTrue(self.errors({"query": "123456"}))

    def test_additional_properties_false(self):
        self.assertTrue(self.errors({"query": "a", "extra": 1}))

    def test_additional_properties_allowed_when_not_false(self):
        r = reg_with({"type": "object", "properties": {"q": {"type": "string"}}})
        self.assertEqual(r.validate_args(r.get("t"), {"q": "a", "extra": 1}), [])

    def test_real_tool_schemas(self):
        r = build_registry()
        self.assertEqual(r.validate_args(r.get("send_email"),
                         {"to": "a@b.com", "subject": "s", "body": "b"}), [])
        self.assertTrue(r.validate_args(r.get("send_email"), {"to": "a@b.com"}))
        self.assertTrue(r.validate_args(r.get("search_docs"), {"query": "x" * 201}))

if __name__ == "__main__":
    unittest.main()
