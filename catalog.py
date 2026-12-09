"""Look up raw translations in a seekable revision-0 GNU MO catalog."""

import os
import struct


class InvalidCatalog(ValueError):
    pass


class Catalog:
    def __init__(self, source):
        self.source = source
        self.size = source.seek(0, os.SEEK_END)
        header = self.read(0, 28)
        magic = header[:4]
        if magic == b"\xde\x12\x04\x95":
            self.order = "<"
        elif magic == b"\x95\x04\x12\xde":
            self.order = ">"
        else:
            raise InvalidCatalog("unknown MO magic")
        _, revision, self.count, self.keys, self.values, hash_count, hash_offset = struct.unpack(
            self.order + "7I", header
        )
        if revision != 0:
            raise InvalidCatalog("only MO revision 0 is supported")
        tables = [(0, 28)]
        for offset, length in ((self.keys, 8 * self.count), (self.values, 8 * self.count),
                               (hash_offset, 4 * hash_count)):
            if length:
                self.bounds(offset, length)
                tables.append((offset, offset + length))
        self.tables = sorted(tables)
        if any(end > start for (_, end), (start, _) in zip(self.tables, self.tables[1:])):
            raise InvalidCatalog("overlapping MO tables")

    def bounds(self, offset, length):
        if offset + length > self.size:
            raise InvalidCatalog("MO range exceeds file size")

    def read(self, offset, length):
        self.bounds(offset, length)
        self.source.seek(offset)
        data = self.source.read(length)
        if len(data) != length:
            raise InvalidCatalog("short MO read")
        return data

    def entry(self, table, index):
        length, offset = struct.unpack(self.order + "2I", self.read(table + 8 * index, 8))
        if length > 1024 * 1024:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        end = offset + length + 1
        if any(offset < table_end and start < end for start, table_end in self.tables):
            raise InvalidCatalog("MO entry overlaps a table")
        data = self.read(offset, length + 1)
        if data[-1] != 0:
            raise InvalidCatalog("MO entry has no terminator")
        return data[:-1]

    def validate(self):
        previous = None
        for index in range(self.count):
            key = self.entry(self.keys, index)
            if previous is not None and key <= previous:
                raise InvalidCatalog("MO keys are not strictly sorted")
            self.entry(self.values, index)
            previous = key
        return self.count

    def lookup(self, key, context=None):
        """Return raw bytes or None. Use validate() once for an untrusted catalog."""
        parts = (key,) if context is None else (context, key)
        if any(not isinstance(part, bytes) or b"\x00" in part or b"\x04" in part for part in parts):
            raise ValueError("singular key and context must be unqualified bytes")
        wanted = b"\x04".join(parts)
        low, high = 0, self.count
        while low < high:
            middle = (low + high) // 2
            actual = self.entry(self.keys, middle)
            if actual == wanted:
                return self.entry(self.values, middle)
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
        return None
