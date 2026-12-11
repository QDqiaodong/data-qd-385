"""Build GNU MO revision 0.1 (minor revision 1) fixtures.

The layout mirrors ``msgfmt``'s writer: a 48-byte header, the static string
descriptor tables, a hash table, the system dependent segment table, the two
sysdep offset tables, the ``struct sysdep_string`` records and finally the
string pools.  Both byte orders are supported.

A row side is a list of tokens:

``('s', bytes)``
    a static piece;
``('r', name)``
    a reference to a declared system dependent segment;
``('q', plain_key)``
    first token only: the static bytes are the whole translation of the
    static row ``plain_key`` (its trailing NUL doubles as the final static
    terminator, so several rows share the same source bytes).
"""

import struct

SEGMENTS_END = 0xFFFFFFFF


def _split(tokens):
    """Return (share_key or None, static chunks, refs).

    ``('q', key)`` may only be the first token.  With no further segment
    references it makes the whole side point at that row's translation bytes
    (sharing them exactly, including the trailing NUL).  With references the
    shared bytes form the first static piece and the final static piece is
    the shared row's own NUL byte, so the expansion appends to shared storage.
    """
    share = None
    chunks = []
    refs = []
    cur = b""
    for index, (kind, value) in enumerate(tokens):
        if kind == 's':
            cur += value
        elif kind == 'r':
            chunks.append(cur)
            cur = b""
            refs.append(value)
        elif kind == 'q' and index == 0:
            share = value
        else:
            raise ValueError("bad sysdep token %r" % (kind,))
    if share is not None and cur:
        raise ValueError("static bytes may not follow a shared span")
    if share is not None and not refs:
        return share, [b""], []
    chunks.append(cur)
    return share, chunks, refs


def build_sysdep_mo(entries, segments, meta=b"", order="<", major=0,
                    minor=1, static_rows=None, hash_size=7):
    """Serialize a minor-revision-1 catalog.

    ``entries`` is a list of ``(orig_tokens, trans_tokens)``.
    ``segments`` is the ordered list of segment names (bytes, NUL excluded).
    ``static_rows`` is a list of ``(key, value)`` plain rows; ``meta`` is
    written as the empty-key row when it is not ``None``.
    """
    static_rows = sorted(static_rows or [])
    names = list(segments)
    n_static = len(static_rows) + (1 if meta is not None else 0)
    n_sys = len(entries)

    sides = []
    for orig, trans in entries:
        sides.append((_split(orig), _split(trans)))

    header_size = 48
    orig_tab = header_size
    trans_tab = orig_tab + 8 * n_static
    hash_off = trans_tab + 8 * n_static
    seg_tab = hash_off + 4 * hash_size
    orig_sys_tab = seg_tab + 8 * len(names)
    trans_sys_tab = orig_sys_tab + 4 * n_sys
    structs_off = trans_sys_tab + 4 * n_sys

    struct_sizes = []
    for pair in sides:
        for share, chunks, refs in pair:
            struct_sizes.append(4 + 8 * (len(refs) + 1))
    struct_offsets = []
    cursor = structs_off
    for size in struct_sizes:
        struct_offsets.append(cursor)
        cursor += size
    strings_off = cursor

    rows = ([(b"", meta)] if meta is not None else []) + static_rows
    key_spans = {}
    value_spans = {}
    pos = strings_off
    for key, value in rows:
        key_spans[key] = (pos, len(key))
        pos += len(key) + 1
    for key, value in rows:
        value_spans[key] = (pos, len(value))
        pos += len(value) + 1
    seg_offsets = []
    for name in names:
        seg_offsets.append(pos)
        pos += len(name) + 1

    pool = bytearray()
    for key, value in rows:
        pool += key + b"\x00"
    for key, value in rows:
        pool += value + b"\x00"
    for name in names:
        pool += name + b"\x00"
    assert len(pool) == pos - strings_off

    structs = bytearray()
    sys_o, sys_t = [], []
    for pair_index, pair in enumerate(sides):
        for side_index, (share, chunks, refs) in enumerate(pair):
            if share is not None:
                if share not in value_spans:
                    raise ValueError("unknown shared row")
                base, size = value_spans[share]
                if refs:
                    sizes = [size] + [len(c) for c in chunks[1:-1]] + [1]
                else:
                    sizes = [size + 1]
            else:
                sizes = [len(chunk) for chunk in chunks[:-1]] \
                    + [len(chunks[-1]) + 1]
                base = pos
                blob = b"".join(chunks[:-1]) + chunks[-1] + b"\x00"
                pool += blob
                pos += len(blob)
            structs += struct.pack(order + "I", base)
            for piece in range(len(refs) + 1):
                ref = SEGMENTS_END if piece == len(refs) \
                    else names.index(refs[piece])
                structs += struct.pack(order + "2I", sizes[piece], ref)
            string_offset = struct_offsets[pair_index * 2 + side_index]
            (sys_o if side_index == 0 else sys_t).append(string_offset)

    hashes = struct.pack(order + "%dI" % hash_size,
                         *[(i + 1) % max(hash_size, 1)
                           for i in range(hash_size)])
    orig_offsets = []
    running = strings_off
    for key, _ in rows:
        orig_offsets.append(running)
        running += len(key) + 1
    trans_offsets = []
    for _, value in rows:
        trans_offsets.append(running)
        running += len(value) + 1
    descs_o = b"".join(struct.pack(order + "2I", len(k), off)
                       for (k, _), off in zip(rows, orig_offsets))
    descs_t = b"".join(struct.pack(order + "2I", len(v), off)
                       for (_, v), off in zip(rows, trans_offsets))
    segtab = b"".join(
        struct.pack(order + "2I", len(names[i]) + 1, seg_offsets[i])
        for i in range(len(names)))
    ost = struct.pack(order + "%dI" % n_sys, *sys_o) if n_sys else b""
    tst = struct.pack(order + "%dI" % n_sys, *sys_t) if n_sys else b""
    hdr = struct.pack(order + "7I", 0x950412DE, (major << 16) | minor,
                      n_static, orig_tab, trans_tab, hash_size, hash_off)
    extras = struct.pack(order + "5I", len(names), seg_tab, n_sys,
                         orig_sys_tab, trans_sys_tab)
    head = hdr + extras + descs_o + descs_t + hashes + segtab + ost + tst \
        + bytes(structs)
    if len(head) != strings_off:
        raise AssertionError((len(head), strings_off))
    return head + bytes(pool)
