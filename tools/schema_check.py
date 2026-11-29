"""Validate JSON instances against ctxtrim's report schemas — stdlib only.

Implements the schema subset ctxtrim's schemas actually use:
  type (str or list), required, properties, items, enum, minimum, maximum,
  oneOf (resolved as "exactly one branch matches").

Usage:
    python tools/schema_check.py SCHEMA INSTANCE       # both JSON files
    python tools/schema_check.py --self-test           # tiny built-in check

Exit codes: 0 valid, 1 invalid, 2 usage error.
"""
from __future__ import annotations

import json
import sys


def _type_ok(value, expected) -> bool:
    checks = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }
    if isinstance(expected, list):
        return any(_type_ok(value, e) for e in expected)
    check = checks.get(expected)
    return check(value) if check else True


def _resolve_ref(schema: dict, root: dict) -> dict:
    ref = schema.get("$ref")
    if not ref:
        return schema
    node = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def validate(instance, schema: dict, root: dict, path: str, errors: list) -> None:
    schema = _resolve_ref(schema, root)
    if "oneOf" in schema:
        matches = 0
        for branch in schema["oneOf"]:
            sub = []
            validate(instance, branch, root, path, sub)
            if not sub:
                matches += 1
        if matches != 1:
            errors.append("{}: matches {} oneOf branches, expected exactly 1"
                          .format(path or "<root>", matches))
        return
    if "type" in schema and not _type_ok(instance, schema["type"]):
        errors.append("{}: expected type {}, got {}".format(
            path or "<root>", schema["type"], type(instance).__name__))
        return
    if "enum" in schema and instance not in schema["enum"]:
        errors.append("{}: {!r} not in enum {}".format(path, instance,
                                                      schema["enum"]))
    if "minimum" in schema and isinstance(instance, (int, float)) \
            and not isinstance(instance, bool) and instance < schema["minimum"]:
        errors.append("{}: {} < minimum {}".format(path, instance,
                                                   schema["minimum"]))
    if "maximum" in schema and isinstance(instance, (int, float)) \
            and not isinstance(instance, bool) and instance > schema["maximum"]:
        errors.append("{}: {} > maximum {}".format(path, instance,
                                                   schema["maximum"]))
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append("{}: missing required property {!r}".format(
                    path or "<root>", key))
        for key, sub in schema.get("properties", {}).items():
            if key in instance:
                validate(instance[key], sub, root,
                         "{}.{}".format(path, key) if path else key, errors)
    elif isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            validate(item, schema["items"], root, "{}[{}]".format(path, i),
                     errors)


def validate_instance(instance, schema_path: str) -> list:
    """Load the schema file and validate *instance*; returns a list of errors."""
    with open(schema_path, "r", encoding="utf-8") as fh:
        schema = json.load(fh)
    errors: list = []
    validate(instance, schema, schema, "", errors)
    return errors


def _self_test() -> int:
    schema = {
        "type": "object",
        "required": ["a"],
        "properties": {"a": {"enum": ["x", "y"]}, "b": {"type": "array",
                                                        "items": {"type": "integer"}}},
    }
    root = schema
    errors: list = []
    validate({"a": "x", "b": [1, 2]}, schema, root, "", errors)
    assert not errors, errors
    validate({"a": "z"}, schema, root, "", errors)
    assert len(errors) == 1, errors  # enum violation only
    return 0


def main(argv: list) -> int:
    if not argv or argv[0] == "--self-test":
        return _self_test()
    if len(argv) != 2:
        print("usage: python tools/schema_check.py SCHEMA INSTANCE_JSON "
              "(or --self-test)", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        instance = json.load(fh)
    errors = validate_instance(instance, argv[0])
    if errors:
        for e in errors:
            print("schema error: {}".format(e), file=sys.stderr)
        return 1
    print("schema OK: {} against {}".format(argv[1], argv[0]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
