"""Read BSL LS fileinfos one JSON value at a time using the standard decoder.

No whole-report materialization or external parser dependency is required.
The caller must exhaust the iterator so trailing/truncated JSON is rejected.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Callable, Iterator


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object member")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("Non-finite JSON literal")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite JSON number")
    return result


class _Reader:
    def __init__(self, stream, checkpoint, chunk_chars, max_value_chars):
        self.stream, self.checkpoint = stream, checkpoint
        self.chunk_chars, self.max_value_chars = chunk_chars, max_value_chars
        self.buffer, self.eof = "", False
        self.decoder = json.JSONDecoder(
            object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float
        )

    def fill(self, size=None):
        self.checkpoint()
        text = self.stream.read(size or self.chunk_chars)
        if not text:
            self.eof = True
        self.buffer += text

    def whitespace(self):
        while True:
            self.buffer = self.buffer.lstrip(" \t\r\n")
            if self.buffer or self.eof:
                return
            self.fill()

    def peek(self):
        self.whitespace()
        return self.buffer[:1]

    def take(self, expected):
        if self.peek() != expected:
            raise ValueError("Unexpected JSON delimiter")
        self.buffer = self.buffer[1:]

    def value(self):
        self.whitespace()
        while True:
            self.checkpoint()
            try:
                value, end = self.decoder.raw_decode(self.buffer)
            except json.JSONDecodeError:
                if self.eof:
                    raise ValueError("Truncated or invalid JSON value") from None
                if len(self.buffer) > self.max_value_chars:
                    raise ValueError("JSON value exceeds the bounded reader limit") from None
                self.fill(max(self.chunk_chars, len(self.buffer)))
                continue
            if end == len(self.buffer) and not self.eof:
                self.fill()
                continue
            if end > self.max_value_chars:
                raise ValueError("JSON value exceeds the bounded reader limit")
            if end < len(self.buffer) and self.buffer[end] not in " \t\r\n,]}:":
                if self.eof or len(self.buffer) > self.max_value_chars:
                    raise ValueError("Invalid JSON token boundary")
                self.fill(max(self.chunk_chars, len(self.buffer)))
                continue
            self.buffer = self.buffer[end:]
            return value


def iter_fileinfos(
    path: Path,
    *,
    checkpoint: Callable[[], None] = lambda: None,
    max_report_bytes: int = 1024 * 1024 * 1024,
    max_value_chars: int = 64 * 1024 * 1024,
    chunk_chars: int = 64 * 1024,
) -> Iterator[dict]:
    before = path.stat()
    if before.st_size > max_report_bytes:
        raise ValueError("BSL report exceeds the bounded file limit")
    if chunk_chars < 1 or max_value_chars < 1:
        raise ValueError("Invalid JSON reader limits")
    with path.open(encoding="utf-8-sig", errors="strict") as stream:
        reader = _Reader(stream, checkpoint, chunk_chars, max_value_chars)
        reader.take("{")
        members, found = set(), False
        if reader.peek() != "}":
            while True:
                key = reader.value()
                if not isinstance(key, str) or key in members:
                    raise ValueError("Invalid or duplicate root member")
                members.add(key)
                reader.take(":")
                if key == "fileinfos":
                    found = True
                    reader.take("[")
                    if reader.peek() != "]":
                        while True:
                            item = reader.value()
                            if not isinstance(item, dict):
                                raise ValueError("BSL file inventory item must be an object")
                            yield item
                            delimiter = reader.peek()
                            if delimiter == "]":
                                break
                            reader.take(",")
                    reader.take("]")
                else:
                    reader.value()
                delimiter = reader.peek()
                if delimiter == "}":
                    break
                reader.take(",")
        reader.take("}")
        if reader.peek() or not found:
            raise ValueError("Trailing JSON data or missing fileinfos")
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (
        after.st_size,
        after.st_mtime_ns,
        after.st_ino,
    ):
        raise ValueError("BSL report changed while reading")
