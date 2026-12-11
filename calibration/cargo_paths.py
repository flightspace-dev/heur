"""Best-effort Cargo dependency paths for diagnostics, compatible with Python 3.9."""

import json
import os
import re

try:
    if os.environ.get("HEUR_CALIBRATION_NO_TOMLLIB") == "1":
        raise ImportError
    import tomllib
except ImportError:
    tomllib = None


def dependency_paths(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key in ("dependencies", "dev-dependencies", "build-dependencies") and isinstance(child, dict):
                for dependency in child.values():
                    if isinstance(dependency, dict) and isinstance(dependency.get("path"), str):
                        yield dependency["path"]
            elif key == "patch" and isinstance(child, dict):
                for registry in child.values():
                    yield from dependency_paths({"dependencies": registry})
            elif key == "replace":
                yield from dependency_paths({"dependencies": child})
            else:
                yield from dependency_paths(child)


# Single-line strings only. JSON decoding accepts a conservative subset of TOML
# basic-string escapes; unsupported escapes and multiline values are skipped.
TOKEN = re.compile(r'''\s*("(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[A-Za-z0-9_+-]+|[.={},\[\]])''')


def tokens(line):
    result = []
    while line.strip() and not line.lstrip().startswith("#"):
        match = TOKEN.match(line)
        if not match:
            return None
        result.append(match[1])
        line = line[match.end():]
    return result


def string(token):
    if token.startswith('"'):
        return json.loads(token)
    if token.startswith("'"):
        return token[1:-1]
    raise ValueError("not a quoted string")


def key(parts):
    if not parts or len(parts) % 2 != 1 or any(p != "." for p in parts[1::2]):
        raise ValueError("unsupported key")
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", p) and not p.startswith(('"', "'"))
           for p in parts[::2]):
        raise ValueError("unsupported key")
    return [string(p) if p.startswith(('"', "'")) else p for p in parts[::2]]


def fallback_dependency_paths(text):
    """Read common single-line Cargo path forms; skip anything uncertain."""
    section = []
    kinds = {"dependencies", "dev-dependencies", "build-dependencies"}
    multiline = None
    for line in text.splitlines():
        # Do not interpret example manifests inside multiline TOML strings.
        if multiline is not None:
            if multiline in line:
                multiline = None
            continue
        delimiters = (chr(34) * 3, chr(39) * 3)
        delimiter = next((d for d in delimiters if d in line), None)
        if delimiter is not None:
            if line.count(delimiter) % 2:
                multiline = delimiter
            continue
        # An unrecognized header must also end the previous table's scope.
        if line.lstrip().startswith("["):
            section = []
            try:
                parts = tokens(line)
                if parts and parts[0] == "[" and parts[-1] == "]":
                    section = key(parts[1:-1])
            except (ValueError, TypeError):
                pass
            continue
        try:
            parts = tokens(line)
            if not parts or "=" not in parts:
                continue
            equal = parts.index("=")
            coordinate = section + key(parts[:equal])
            value = parts[equal + 1:]
            # Workspace/target prefixes are supported. Patch and replace are
            # cheap to recognize too, matching the full TOML reader.
            dependency = next((i for i, p in enumerate(coordinate) if p in kinds), None)
            if dependency is None:
                if coordinate[:1] == ["patch"]:
                    dependency = 1
                elif coordinate[:1] == ["replace"]:
                    dependency = 0
                else:
                    continue
            suffix = coordinate[dependency + 1:]
            if len(suffix) == 2 and suffix[-1] == "path" and len(value) == 1:
                yield string(value[0])
            elif len(suffix) == 1 and value[:1] == ["{"] and value[-1:] == ["}"]:
                # Only flat inline tables; never mistake text inside a string
                # or a nested table for a path field.
                fields = [[]]
                for token in value[1:-1]:
                    if token in ("{", "}", "[", "]"):
                        raise ValueError("nested inline value")
                    if token == ",":
                        fields.append([])
                    else:
                        fields[-1].append(token)
                paths = []
                for field in fields:
                    if not field and field is fields[-1]:
                        continue  # Optional trailing comma.
                    if len(field) != 3 or field[1] != "=":
                        raise ValueError("unsupported inline field")
                    if key(field[:1]) == ["path"]:
                        paths.append(string(field[2]))
                if len(paths) == 1:
                    yield paths[0]
        except (ValueError, TypeError, IndexError):
            continue


def manifest_dependency_paths(manifest):
    """Unreadable or malformed manifests must not abort this diagnostic."""
    try:
        text = manifest.read_text(encoding="utf-8")
        if tomllib is not None:
            return list(dependency_paths(tomllib.loads(text)))
        return list(fallback_dependency_paths(text))
    except (OSError, ValueError, RecursionError):
        return []
