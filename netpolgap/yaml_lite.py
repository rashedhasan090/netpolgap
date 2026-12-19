"""Minimal pure-stdlib multi-document YAML & JSON parser with line numbers.

Supports the subset of YAML used by Kubernetes manifests:
- Multi-document streams separated by --- / ...
- Block mappings and sequences (including compact '- key: value' items)
- Flow mappings {...} and sequences [...] (including nested flow)
- Single- and double-quoted strings, comments, booleans, ints, nulls
- Line-number tracking for documents and mapping keys
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


class YamlParseError(ValueError):
    """Raised when a manifest cannot be parsed."""


@dataclass
class ParsedDoc:
    data: Any
    start_line: int
    line_map: dict[tuple[Any, ...], int]


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _find_colon(text: str) -> int:
    """Find the first mapping ':' outside quotes and flow brackets."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return idx
    return -1


def _find_colon_relaxed(text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return idx
    return -1


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                items.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            cidx = _find_colon(part)
            if cidx == -1:
                cidx = _find_colon_relaxed(part)
            if cidx == -1:
                raise YamlParseError(f"Invalid flow mapping entry: {part!r}")
            k = _parse_scalar(part[:cidx])
            v = _parse_scalar(part[cidx + 1 :])
            out[str(k)] = v
        return out
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_flow_items(inner)]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if (s.isdigit() and (len(s) == 1 or not s.startswith("0"))) or (
        s.startswith("-") and s[1:].isdigit() and (len(s) == 2 or not s[1:].startswith("0"))
    ):
        return int(s)
    return s


@dataclass
class _Line:
    lineno: int
    indent: int
    text: str


class _BlockParser:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines
        self.pos = 0
        self.line_map: dict[tuple[Any, ...], int] = {}

    def parse(self) -> Any:
        if not self.lines:
            return None
        return self._parse_node(self.lines[0].indent, ())

    def _peek(self) -> _Line | None:
        if self.pos < len(self.lines):
            return self.lines[self.pos]
        return None

    def _parse_node(self, min_indent: int, path: tuple[Any, ...]) -> Any:
        cur = self._peek()
        if cur is None or cur.indent < min_indent:
            return None
        if cur.text == "-" or cur.text.startswith("- "):
            return self._parse_sequence(cur.indent, path)
        if _find_colon(cur.text) != -1:
            return self._parse_mapping(cur.indent, path)
        self.pos += 1
        return _parse_scalar(cur.text)

    def _parse_sequence(self, seq_indent: int, path: tuple[Any, ...]) -> list[Any]:
        items: list[Any] = []
        while True:
            cur = self._peek()
            if cur is None or cur.indent != seq_indent:
                break
            if not (cur.text == "-" or cur.text.startswith("- ")):
                break
            idx = len(items)
            item_path = path + (idx,)
            self.line_map[item_path] = cur.lineno
            rest = cur.text[1:].lstrip(" ")
            rest_indent = cur.indent + (len(cur.text) - len(rest)) if rest else cur.indent + 2
            self.pos += 1

            if not rest:
                nxt = self._peek()
                if nxt is not None and nxt.indent > seq_indent:
                    items.append(self._parse_node(nxt.indent, item_path))
                else:
                    items.append(None)
                continue

            if rest == "-" or rest.startswith("- "):
                synthetic = _Line(cur.lineno, rest_indent, rest)
                self.lines.insert(self.pos, synthetic)
                items.append(self._parse_sequence(rest_indent, item_path))
                continue

            cidx = _find_colon(rest)
            if cidx != -1:
                synthetic = _Line(cur.lineno, rest_indent, rest)
                self.lines.insert(self.pos, synthetic)
                items.append(self._parse_mapping(rest_indent, item_path))
                continue

            items.append(_parse_scalar(rest))
        return items

    def _parse_mapping(self, map_indent: int, path: tuple[Any, ...]) -> dict[str, Any]:
        mapping: dict[str, Any] = {}
        while True:
            cur = self._peek()
            if cur is None or cur.indent != map_indent:
                break
            if cur.text == "-" or cur.text.startswith("- "):
                break
            cidx = _find_colon(cur.text)
            if cidx == -1:
                break
            raw_key = cur.text[:cidx].strip()
            key = str(_parse_scalar(raw_key))
            val_part = cur.text[cidx + 1 :].strip()
            key_path = path + (key,)
            self.line_map[key_path] = cur.lineno
            self.pos += 1

            if val_part in ("|", ">", "|-", ">-", "|+", ">+"):
                block_lines: list[str] = []
                block_indent: int | None = None
                while True:
                    nxt = self._peek()
                    if nxt is None or nxt.indent <= map_indent:
                        break
                    if block_indent is None:
                        block_indent = nxt.indent
                    pad = " " * max(0, nxt.indent - block_indent)
                    block_lines.append(pad + nxt.text)
                    self.pos += 1
                mapping[key] = "\n".join(block_lines)
            elif val_part:
                mapping[key] = _parse_scalar(val_part)
            else:
                nxt = self._peek()
                if nxt is not None and (
                    nxt.indent > map_indent
                    or (nxt.indent == map_indent and (nxt.text == "-" or nxt.text.startswith("- ")))
                ):
                    mapping[key] = self._parse_node(nxt.indent, key_path)
                else:
                    mapping[key] = None
        return mapping


def parse_yaml_documents(text: str, filename: str = "<stdin>") -> list[ParsedDoc]:
    """Parse a YAML or JSON string into one or more ParsedDoc objects."""
    stripped = text.lstrip()
    if not stripped:
        return []
    if stripped[0] in "{[":
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                return [ParsedDoc(data=item, start_line=1, line_map={}) for item in obj if item is not None]
            return [ParsedDoc(data=obj, start_line=1, line_map={})]
        except json.JSONDecodeError:
            pass

    raw_lines = text.splitlines()
    doc_chunks: list[tuple[int, list[_Line]]] = []
    cur_lines: list[_Line] = []
    cur_start: int | None = None

    for lineno, raw in enumerate(raw_lines, start=1):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        s = cleaned.strip()
        if s == "---" or s.startswith("--- "):
            if cur_lines and cur_start is not None:
                doc_chunks.append((cur_start, cur_lines))
                cur_lines = []
                cur_start = None
            rest = s[3:].strip()
            if rest:
                cur_start = lineno
                cur_lines.append(_Line(lineno=lineno, indent=0, text=rest))
            continue
        if s == "...":
            if cur_lines and cur_start is not None:
                doc_chunks.append((cur_start, cur_lines))
                cur_lines = []
                cur_start = None
            continue
        ws_len = len(cleaned) - len(cleaned.lstrip(" \t"))
        if "\t" in cleaned[:ws_len]:
            raise YamlParseError(f"{filename}:{lineno}: tabs are not allowed for YAML indentation")
        indent = ws_len
        if False:
            raise YamlParseError(f"{filename}:{lineno}: tabs are not allowed for YAML indentation")
        if cur_start is None:
            cur_start = lineno
        cur_lines.append(_Line(lineno=lineno, indent=indent, text=cleaned.lstrip(" ")))

    if cur_lines and cur_start is not None:
        doc_chunks.append((cur_start, cur_lines))

    docs: list[ParsedDoc] = []
    for start_line, lines in doc_chunks:
        parser = _BlockParser(list(lines))
        data = parser.parse()
        if data is not None:
            docs.append(ParsedDoc(data=data, start_line=start_line, line_map=parser.line_map))
    return docs
