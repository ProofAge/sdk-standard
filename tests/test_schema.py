import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _schema import SchemaError, validate  # noqa: E402


class SchemaTest(unittest.TestCase):
    def ok(self, instance, schema):
        self.assertEqual(validate(instance, schema), [])

    def bad(self, instance, schema):
        self.assertNotEqual(validate(instance, schema), [])

    def test_type(self):
        self.ok("a", {"type": "string"})
        self.bad(1, {"type": "string"})
        self.ok(None, {"type": ["string", "null"]})
        self.bad(1, {"type": ["string", "null"]})
        self.ok(3, {"type": "integer"})
        self.bad(True, {"type": "integer"})
        self.bad(1.5, {"type": "integer"})
        self.ok(1.5, {"type": "number"})
        self.ok(True, {"type": "boolean"})
        self.ok({}, {"type": "object"})
        self.ok([], {"type": "array"})

    def test_properties(self):
        schema = {"type": "object", "properties": {"a": {"type": "integer"}}}
        self.ok({"a": 1, "b": "free"}, schema)
        self.bad({"a": "x"}, schema)

    def test_required(self):
        self.ok({"a": 1}, {"required": ["a"]})
        self.bad({}, {"required": ["a"]})

    def test_additional_properties_false_or_schema(self):
        self.ok({"a": 1}, {"properties": {"a": {}}, "additionalProperties": False})
        self.bad({"a": 1, "b": 2}, {"properties": {"a": {}}, "additionalProperties": False})
        self.ok({"x": "s"}, {"additionalProperties": {"type": "string"}})
        self.bad({"x": 1}, {"additionalProperties": {"type": "string"}})

    def test_items(self):
        self.ok([1, 2], {"items": {"type": "integer"}})
        self.bad([1, "a"], {"items": {"type": "integer"}})

    def test_enum(self):
        self.ok("a", {"enum": ["a", "b"]})
        self.bad("c", {"enum": ["a", "b"]})

    def test_const(self):
        self.ok(1, {"const": 1})
        self.bad(2, {"const": 1})
        self.bad(True, {"const": 1})

    def test_one_of(self):
        schema = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
        self.ok("a", schema)
        self.bad(1.5, schema)
        self.bad("a", {"oneOf": [{"type": "string"}, {"minLength": 1}]})

    def test_ref(self):
        schema = {"$defs": {"n": {"type": "integer"}}, "properties": {"a": {"$ref": "#/$defs/n"}}}
        self.ok({"a": 1}, schema)
        self.bad({"a": "x"}, schema)

    def test_pattern(self):
        self.ok("abc", {"pattern": "^a"})
        self.bad("xbc", {"pattern": "^a"})

    def test_min_items(self):
        self.ok([1], {"minItems": 1})
        self.bad([], {"minItems": 1})

    def test_min_length(self):
        self.ok("a", {"minLength": 1})
        self.bad("", {"minLength": 1})

    def test_minimum(self):
        self.ok(1, {"minimum": 1})
        self.bad(0, {"minimum": 1})

    def test_ignored_keywords(self):
        self.ok(1, {"$schema": "x", "$id": "y", "title": "t", "description": "d", "type": "integer"})

    def test_error_names_the_json_path(self):
        schema = {"type": "object", "properties": {"cases": {"type": "array", "items": {"type": "object", "required": ["kind"]}}}}
        self.assertEqual(validate({"cases": [{}]}, schema), ["$.cases[0]: missing required property 'kind'"])

    def test_unknown_keyword_is_refused(self):
        with self.assertRaises(SchemaError):
            validate({}, {"type": "object", "maxProperties": 1})


if __name__ == "__main__":
    unittest.main()
