"""Build synthetic revision-0 MO fixtures without host gettext tools."""

import struct


MESSAGES = {
    b"": b"Content-Type: text/plain; charset=UTF-8\n",
    b"Archive": "归档".encode(),
    b"menu\x04Archive": "移入档案".encode(),
    b"paused": b"",
}


def build_mo(messages, order="<"):
    """Serialize ``{key: translation}`` (already-context-qualified keys)."""
    entries = sorted(messages.items())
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


def fixture(order="<", messages=None):
    return build_mo(MESSAGES if messages is None else messages, order)


BIG_LARGE = 15
BIG_LARGE_SIZE = 880 * 1024
BIG_CHANGED = 32
# Regular keys fill the remaining slots so A and C hold exactly 180k entries.
BIG_COUNT = 180_000 - BIG_LARGE - BIG_CHANGED - 2


def big_catalog(version, order="<"):
    """Three-version acceptance fixture: A, B or C with exactly 180k entries.

    ``context-key`` has a distinct translation per version; ``state-key`` is
    present/absent/empty across A/B/C.  Each version carries 15 entries whose
    translation is 880 KiB; at most 32 entries differ between neighbours and
    the changed payload stays within the 2 MiB budget.
    """
    words = (b"alpha", b"bravo", b"charlie")
    messages = {}
    for index in range(BIG_COUNT):
        key = f"msg{index:06d}".encode()
        messages[key] = b"v" + str(index).encode()
    # The 15 large entries are byte-identical across versions so the
    # neighbour diff stays inside the 32-item / 2 MiB change budget.
    for index in range(BIG_LARGE):
        messages[f"bulk{index:02d}".encode()] = (
            b"bulk" + b"x" * (BIG_LARGE_SIZE - 4))
    messages[b"context\x04term"] = words[version]
    if version == 0:
        messages[b"state-key"] = b"present-A"
    elif version == 1:
        pass  # intentionally absent in B
    else:
        messages[b"state-key"] = b""
    # Change exactly 32 entries between adjacent versions; payloads are tiny.
    for index in range(BIG_CHANGED):
        messages[f"chg{index:03d}".encode()] = f"v{version}-{index}".encode()
    assert len(messages) in (BIG_COUNT + BIG_LARGE + 1 + BIG_CHANGED,
                             BIG_COUNT + BIG_LARGE + 2 + BIG_CHANGED)
    assert len(messages) <= 180_000
    return build_mo(messages, order)
