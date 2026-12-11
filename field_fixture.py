"""Synthetic fixture reproducing the field-catalog acceptance geometry.

Layout of the translation region (all offsets relative to the MO start):

* a tightly packed ~12 MiB block of incompressible bulk rows;
* three target entries whose *old* translation blobs are shared with
  unmodified ``field\\x04shareN`` rows (same descriptor);
* a 24 KiB exclusive old span for ``long24-entry`` (same-length replacement
  can only fit back there);
* two deliberate free gaps of exactly 20 KiB and 14 KiB, each bounded by
  occupied boundary rows.

The four new segments (including their NUL terminators) are 14, 12, 8 and
24 KiB.  Exact packing places the 24 KiB segment back at its old span, the
14 KiB segment in the 14 KiB gap and the 12+8 KiB pair consecutively in the
20 KiB gap.
"""

import os
import random
import struct

KIB = 1024

SEG_W1 = 14 * KIB
SEG_W2 = 12 * KIB
SEG_W3 = 8 * KIB
SEG_LONG = 24 * KIB
GAP_BIG = 20 * KIB
GAP_SMALL = 14 * KIB

BULK_ROW = 2048
BULK_COUNT = (12 * KIB * KIB + 256 * KIB) // BULK_ROW  # 6272 rows

METADATA = b"Content-Type: text/plain; charset=UTF-8\n"
SHARED_OLD = [
    b"OLD-SHARED-W1-BLOB-0001",
    b"OLD-SHARED-W2-BLOB-0002!",
    b"OLD-SHARED-W3-BLOB-0003!!",
]
BOUNDARY_KEYS = [
    b"gap-boundary-a",
    b"gap-boundary-b",
    b"gap-boundary-c",
    b"gap-boundary-d",
]


def build_acceptance_field_mo(order="<", seed=20261210):
    """Return ``(mo_bytes, spec)`` with the prescribed geometry."""
    rnd = random.Random(seed)

    messages = {b"": METADATA}
    for i in range(BULK_COUNT):
        messages[f"bulk{i:06d}".encode()] = rnd.randbytes(BULK_ROW)

    for j in range(3):
        messages[f"field\x04w{j + 1}".encode()] = SHARED_OLD[j]
        messages[f"field\x04share{j + 1}".encode()] = SHARED_OLD[j]
    messages[b"field\x04keep1"] = b"keep-one"
    messages[b"field\x04keep2"] = b"keep-two"
    for key in BOUNDARY_KEYS:
        messages[key] = b"boundary-" + key[len(b"gap-"):] + b"-value"

    long_old = rnd.randbytes(SEG_LONG - 1)
    messages[b"long24-entry"] = long_old

    new_w1 = rnd.randbytes(SEG_W1 - 1)
    new_w2 = rnd.randbytes(SEG_W2 - 1)
    new_w3 = rnd.randbytes(SEG_W3 - 1)
    long_new = rnd.randbytes(SEG_LONG - 1)

    changes = {
        (b"w1", b"field"): new_w1,
        (b"w2", b"field"): new_w2,
        (b"w3", b"field"): new_w3,
        (b"long24-entry", None): long_new,
    }
    new_group = {
        (b"w1", b"field"): new_w1,
        (b"w2", b"field"): new_w2,
        (b"w3", b"field"): new_w3,
        (b"long24-entry", None): long_new,
    }
    old_group = {
        (b"w1", b"field"): SHARED_OLD[0],
        (b"w2", b"field"): SHARED_OLD[1],
        (b"w3", b"field"): SHARED_OLD[2],
        (b"long24-entry", None): long_old,
    }
    unchanged = [
        ((b"share1", b"field"), SHARED_OLD[0]),
        ((b"share2", b"field"), SHARED_OLD[1]),
        ((b"share3", b"field"), SHARED_OLD[2]),
        ((b"keep1", b"field"), b"keep-one"),
        ((b"keep2", b"field"), b"keep-two"),
        ((BOUNDARY_KEYS[0], None), messages[BOUNDARY_KEYS[0]]),
        ((BOUNDARY_KEYS[3], None), messages[BOUNDARY_KEYS[3]]),
        ((b"", None), METADATA),
        ((b"bulk000000", None), messages[b"bulk000000"]),
        ((f"bulk{BULK_COUNT - 1:06d}".encode(), None),
         messages[f"bulk{BULK_COUNT - 1:06d}".encode()]),
    ]

    entries = sorted(messages.items())
    count = len(entries)
    key_table_off = 28
    value_table_off = key_table_off + 8 * count
    key_pool_off = value_table_off + 8 * count

    key_pool = bytearray()
    key_abs_off = {}
    for key, _value in entries:
        key_abs_off[key] = key_pool_off + len(key_pool)
        key_pool.extend(key)
        key_pool.append(0)

    region_base = key_pool_off + len(key_pool)
    region = bytearray()
    value_rel_off = {}

    def emit(key, data):
        value_rel_off[key] = len(region)
        region.extend(data)
        region.append(0)

    def reserve(size):
        offset = len(region)
        region.extend(b"\x00" * size)
        return offset

    # 1. Tight bulk block.
    for i in range(BULK_COUNT):
        emit(f"bulk{i:06d}".encode(), messages[f"bulk{i:06d}".encode()])
    # 2. Global metadata row.
    emit(b"", METADATA)
    # 3. Shared old blobs, each referenced by one target and one sharer.
    for j in range(3):
        blob = SHARED_OLD[j]
        offset = len(region)
        region.extend(blob)
        region.append(0)
        value_rel_off[f"field\x04w{j + 1}".encode()] = offset
        value_rel_off[f"field\x04share{j + 1}".encode()] = offset
    # 4. Small unmodified context words.
    emit(b"field\x04keep1", b"keep-one")
    emit(b"field\x04keep2", b"keep-two")
    # 5. Boundary before the big gap.
    emit(BOUNDARY_KEYS[0], messages[BOUNDARY_KEYS[0]])
    # 6. 20 KiB free gap.
    g_big_rel = reserve(GAP_BIG)
    # 7. Boundary between big gap and the 24 KiB old span.
    emit(BOUNDARY_KEYS[1], messages[BOUNDARY_KEYS[1]])
    # 8. The 24 KiB exclusive old word span (changed entry's own bytes).
    t4_rel = len(region)
    region.extend(long_old)
    region.append(0)
    value_rel_off[b"long24-entry"] = t4_rel
    # 9. Boundary after the 24 KiB span.
    emit(BOUNDARY_KEYS[2], messages[BOUNDARY_KEYS[2]])
    # 10. 14 KiB free gap.
    g_small_rel = reserve(GAP_SMALL)
    # 11. Final boundary.
    emit(BOUNDARY_KEYS[3], messages[BOUNDARY_KEYS[3]])

    tables = bytearray(16 * count)
    for row, (key, value) in enumerate(entries):
        struct.pack_into(order + "2I", tables, 8 * row,
                         len(key), key_abs_off[key])
        struct.pack_into(order + "2I", tables, 8 * count + 8 * row,
                         len(value), region_base + value_rel_off[key])
    header = struct.pack(order + "7I", 0x950412DE, 0, count,
                         key_table_off, value_table_off, 0, 0)
    mo = bytes(header) + bytes(tables) + bytes(key_pool) + bytes(region)

    layout = {
        "region_base": region_base,
        "g_big": region_base + g_big_rel,
        "g_small": region_base + g_small_rel,
        "t4_old": region_base + t4_rel,
        "gap_big_size": GAP_BIG,
        "gap_small_size": GAP_SMALL,
        "t4_size": SEG_LONG,
        "segment_sizes": {"w1": SEG_W1, "w2": SEG_W2, "w3": SEG_W3,
                          "long24": SEG_LONG},
        "count": count,
    }
    spec = {
        "changes": changes,
        "new_group": new_group,
        "old_group": old_group,
        "unchanged": unchanged,
        "layout": layout,
        "order": order,
    }
    return mo, spec


class FieldMedium:
    """Bytearray-backed fixed medium with write accounting and crash hooks."""

    def __init__(self, data, crash_write_call=None, crash_sync=None,
                 on_event=None):
        self.data = bytearray(data)
        self.size = len(data)
        self.written_bytes = 0      # bytes in fully completed write_at calls
        self.requested_bytes = 0    # all bytes offered to write_at
        self.write_calls = 0
        self.sync_calls = 0
        self.crash_write_call = crash_write_call
        self.crash_sync = crash_sync
        self.on_event = on_event

    def read_at(self, offset, n):
        if offset < 0 or offset + n > self.size:
            raise OSError("field medium read outside fixed range")
        return bytes(self.data[offset:offset + n])

    def write_at(self, offset, data):
        self.write_calls += 1
        self.requested_bytes += len(data)
        if self.on_event is not None:
            self.on_event("before_write", self)
        if self.crash_write_call is not None and \
                self.write_calls == self.crash_write_call:
            # Simulate power loss mid-write: only a prefix is durable.
            cut = max(1, len(data) // 2)
            self.data[offset:offset + cut] = bytes(data[:cut])
            raise PowerLoss("simulated power loss during write_at")
        if offset < 0 or offset + len(data) > self.size:
            raise OSError("field medium write outside fixed range")
        self.data[offset:offset + len(data)] = bytes(data)
        self.written_bytes += len(data)
        if self.on_event is not None:
            self.on_event("after_write", self)

    def sync(self):
        self.sync_calls += 1
        if self.on_event is not None:
            self.on_event("sync", self)
        if self.crash_sync is not None and self.sync_calls == self.crash_sync:
            raise PowerLoss("simulated power loss during sync")


class PowerLoss(Exception):
    """Raised by crash-injecting media to stand in for process death."""


def workdir_logical_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.stat(os.path.join(root, name)).st_size
            except FileNotFoundError:
                pass
    return total
