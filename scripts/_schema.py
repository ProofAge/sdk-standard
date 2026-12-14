"""A validator for the small subset of JSON Schema (draft 2020-12) the fixture schemas use."""
from __future__ import annotations

import re

IGNORED = {"$schema", "$id", "$defs", "title", "description"}
KNOWN = IGNORED | {
    "type", "properties", "required", "additionalProperties", "items", "enum", "const",
    "oneOf", "$ref", "pattern", "minItems", "minLength", "minimum",
}


class SchemaError(Exception):
    """Raised for a schema keyword outside the supported subset."""


def _type_ok(instance: object, name: str) -> bool:
    if name == "object":
        return isinstance(instance, dict)
    if name == "array":
        return isinstance(instance, list)
    if name == "string":
        return isinstance(instance, str)
    if name == "boolean":
        return isinstance(instance, bool)
    if name == "null":
        return instance is None
    if name == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if name == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    raise SchemaError("unknown type " + repr(name))


def _same(a: object, b: object) -> bool:
    """Equality that does not treat True as 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _resolve(ref: str, root: dict) -> dict:
    prefix = "#/$defs/"
    if not ref.startswith(prefix) or ref[len(prefix):] not in root.get("$defs", {}):
        raise SchemaError("unsupported $ref " + repr(ref))
    return root["$defs"][ref[len(prefix):]]


def _validate(instance: object, schema: dict, root: dict, path: str) -> list[str]:
    errors: list[str] = []
    for keyword in schema:
        if keyword not in KNOWN:
            raise SchemaError("unsupported keyword " + repr(keyword))
    if "$ref" in schema:
        errors += _validate(instance, _resolve(schema["$ref"], root), root, path)
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(instance, n) for n in names):
            errors.append("%s: expected type %s" % (path, " or ".join(names)))
            return errors
    if "const" in schema and not _same(instance, schema["const"]):
        errors.append("%s: expected the constant %r" % (path, schema["const"]))
    if "enum" in schema and not any(_same(instance, v) for v in schema["enum"]):
        errors.append("%s: expected one of %r" % (path, schema["enum"]))
    if "oneOf" in schema:
        matching = sum(1 for branch in schema["oneOf"] if not _validate(instance, branch, root, path))
        if matching != 1:
            errors.append("%s: matches %d of the oneOf branches, expected exactly 1" % (path, matching))
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append("%s: does not match the pattern %r" % (path, schema["pattern"]))
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append("%s: shorter than %d characters" % (path, schema["minLength"]))
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append("%s: below the minimum %r" % (path, schema["minimum"]))
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append("%s: fewer than %d items" % (path, schema["minItems"]))
        if "items" in schema:
            for i, item in enumerate(instance):
                errors += _validate(item, schema["items"], root, "%s[%d]" % (path, i))
    if isinstance(instance, dict):
        for name in schema.get("required", []):
            if name not in instance:
                errors.append("%s: missing required property %r" % (path, name))
        properties = schema.get("properties", {})
        for name, value in instance.items():
            if name in properties:
                errors += _validate(value, properties[name], root, "%s.%s" % (path, name))
            elif schema.get("additionalProperties") is False:
                errors.append("%s: unexpected property %r" % (path, name))
            elif isinstance(schema.get("additionalProperties"), dict):
                errors += _validate(value, schema["additionalProperties"], root, "%s.%s" % (path, name))
    return errors


def validate(instance: object, schema: dict) -> list[str]:
    """Return the errors of `instance` against `schema`; an empty list means valid."""
    return _validate(instance, schema, schema, "$")
