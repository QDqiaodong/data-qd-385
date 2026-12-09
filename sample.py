"""Build a synthetic revision-0 MO fixture without host gettext tools."""

import struct


MESSAGES = {
    b"": b"Content-Type: text/plain; charset=UTF-8\n",
    b"Archive": "归档".encode(),
    b"menu\x04Archive": "移入档案".encode(),
    b"paused": b"",
}


def fixture(order="<", messages=None):
    entries = sorted((MESSAGES if messages is None else messages).items())
    count = len(entries)
    keys = 28
    values = keys + count * 8
    pool = bytearray()
    tables = bytearray()
    for column in (0, 1):
        for entry in entries:
            text = entry[column]
            tables.extend(struct.pack(order + "2I", len(text), values + count * 8 + len(pool)))
            pool.extend(text + b"\x00")
    return struct.pack(order + "7I", 0x950412DE, 0, count, keys, values, 0, 0) + tables + pool
