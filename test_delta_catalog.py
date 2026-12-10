"""Tests for random-access catalog deltas (build_delta / DeltaCatalog)."""

import io
import os
import random
import struct
import tempfile
import unittest

from catalog import (
    Catalog,
    DeltaCatalog,
    InvalidCatalog,
    build_delta,
)
from sample import build_mo


# ---------------------------------------------------------------------------
# Test doubles for the edge transport contract
# ---------------------------------------------------------------------------

class CountingBase:
    """Seekable old-MO source counting bytes returned by ``read``."""

    def __init__(self, data):
        self._buf = io.BytesIO(data)
        self.bytes_read = 0

    def seek(self, offset, whence=os.SEEK_SET):
        return self._buf.seek(offset, whence)

    def read(self, length=-1):
        chunk = self._buf.read(length)
        self.bytes_read += len(chunk)
        return chunk

    def close(self):
        self._buf.close()


class CountingPatch:
    """Remote-style patch with ``size`` and ``read_at``; may short-read."""

    def __init__(self, data, chunk=None):
        self._data = data
        self.size = len(data)
        self.chunk = chunk
        self.bytes_read = 0

    def read_at(self, offset, n):
        if self.chunk is not None:
            n = min(n, self.chunk)
        chunk = self._data[offset:offset + n]
        self.bytes_read += len(chunk)
        return chunk


class MeterPatch:
    """Delivers at most ``cap`` bytes per armed lookup window, then EOF."""

    def __init__(self, data, raising=False):
        self._data = data
        self.size = len(data)
        self.cap = None
        self.delivered = 0
        self.raising = raising

    def arm(self, cap):
        self.cap = cap
        self.delivered = 0

    def disarm(self):
        self.cap = None

    def read_at(self, offset, n):
        if self.cap is not None:
            remaining = self.cap - self.delivered
            if remaining <= 0:
                if self.raising:
                    raise OSError("delivery budget exhausted")
                return b""
            if self.raising and n > remaining:
                raise OSError("delivery budget exhausted")
            n = min(n, remaining)
        chunk = self._data[offset:offset + n]
        self.delivered += len(chunk)
        return chunk


class FilePatch:
    """``read_at`` over a real delta file via pread."""

    def __init__(self, path):
        self._fd = os.open(path, os.O_RDONLY)
        self.size = os.fstat(self._fd).st_size

    def read_at(self, offset, n):
        return os.pread(self._fd, n, offset)

    def close(self):
        os.close(self._fd)


def hard_bytes(seed, size):
    return random.Random(seed).randbytes(size)


def small_pair(order="<"):
    base = {
        b"": b"Content-Type: text/plain; charset=UTF-8\n",
        b"Archive": "归档".encode(),
        b"menu\x04Archive": "旧菜单".encode(),
        b"paused": b"",
        b"gone": b"will be deleted",
        b"common": b"same everywhere",
    }
    target = {
        b"": b"Content-Type: text/plain; charset=UTF-8\n",
        b"Archive": "归档".encode(),
        b"menu\x04Archive": "新菜单".encode(),   # context translation changed
        b"paused": b"",
        # b"gone" deleted
        b"common": b"same everywhere",
        b"added": b"fresh entry",
        b"ctx2\x04term": b"context value",
    }
    return build_mo(base, order), build_mo(target, order)


class DeltaSemanticsTests(unittest.TestCase):
    def test_lookup_contract_matches_catalog_in_both_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                base_mo, target_mo = small_pair(order)
                delta = build_delta(base_mo, target_mo, io.BytesIO())
                patch = CountingPatch(delta, chunk=3)  # aggressive short reads
                dc = DeltaCatalog(io.BytesIO(base_mo), patch)
                oracle = Catalog(io.BytesIO(target_mo))
                self.assertEqual(dc.lookup(b"Archive"), "归档".encode())
                self.assertEqual(dc.lookup(b"Archive", b"menu"), "新菜单".encode())
                self.assertEqual(dc.lookup(b"term", b"ctx2"), b"context value")
                self.assertEqual(dc.lookup(b"paused"), b"")
                self.assertIsNone(dc.lookup(b"gone"))
                self.assertIsNone(dc.lookup(b"missing"))
                self.assertEqual(dc.lookup(b"common"), b"same everywhere")
                # Every target key/context pair agrees with a full Catalog.
                for raw, value in sorted({
                        b"": b"Content-Type: text/plain; charset=UTF-8\n",
                        b"Archive": "归档".encode(),
                        b"menu\x04Archive": "新菜单".encode(),
                        b"paused": b"",
                        b"common": b"same everywhere",
                        b"added": b"fresh entry",
                        b"ctx2\x04term": b"context value"}.items()):
                    if b"\x04" in raw:
                        ctx, key = raw.split(b"\x04", 1)
                        self.assertEqual(dc.lookup(key, ctx), value)
                        self.assertEqual(oracle.lookup(key, ctx), value)
                    else:
                        self.assertEqual(dc.lookup(raw), value)
                        self.assertEqual(oracle.lookup(raw), value)
                with self.assertRaises(ValueError):
                    dc.lookup(b"bad\x00")
                with self.assertRaises(ValueError):
                    dc.lookup(b"k", b"bad\x04ctx")

    def test_materialize_is_byte_identical_and_independently_readable(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                base_mo, target_mo = small_pair(order)
                delta = build_delta(base_mo, target_mo, io.BytesIO())
                dc = DeltaCatalog(io.BytesIO(base_mo),
                                  CountingPatch(delta, chunk=1))
                out = io.BytesIO()
                dc.materialize(out)
                self.assertEqual(out.getvalue(), target_mo)
                rebuilt = Catalog(io.BytesIO(out.getvalue()))
                self.assertEqual(rebuilt.validate(), 7)
                self.assertEqual(rebuilt.lookup(b"Archive", b"menu"),
                                 "新菜单".encode())

    def test_empty_catalogs(self):
        empty = build_mo({}, "<")
        delta = build_delta(empty, empty, io.BytesIO())
        self.assertEqual(len(delta), 64)
        self.assertEqual(delta[:8], b"DMODLT01")
        self.assertEqual(delta[8], 1)          # format version
        self.assertEqual(delta[9], 0)          # little endian
        self.assertEqual(struct.unpack_from("<H", delta, 10)[0], 64)
        fields = struct.unpack_from("<13I", delta, 12)
        (base_count, target_count, plan_off, plan_len, special_off,
         special_len, key_off, key_len, value_off, value_len,
         total_size, base_size, flags) = fields
        self.assertEqual((base_count, target_count), (0, 0))
        self.assertEqual((plan_off, plan_len), (64, 0))
        self.assertEqual((special_off, special_len), (64, 0))
        self.assertEqual((key_off, key_len), (64, 0))
        self.assertEqual((value_off, value_len), (64, 0))
        self.assertEqual(total_size, 64)
        self.assertEqual(base_size, 28)
        dc = DeltaCatalog(io.BytesIO(empty), CountingPatch(delta))
        self.assertIsNone(dc.lookup(b"anything"))
        out = io.BytesIO()
        dc.materialize(out)
        self.assertEqual(out.getvalue(), empty)

    def test_path_inputs_and_path_destination(self):
        base_mo, target_mo = small_pair(">")
        with tempfile.TemporaryDirectory() as work:
            base_path = os.path.join(work, "base.mo")
            target_path = os.path.join(work, "target.mo")
            delta_path = os.path.join(work, "delta.bin")
            rebuilt_path = os.path.join(work, "rebuilt.mo")
            with open(base_path, "wb") as f:
                f.write(base_mo)
            with open(target_path, "wb") as f:
                f.write(target_mo)
            returned = build_delta(base_path, target_path, delta_path)
            with open(delta_path, "rb") as f:
                self.assertEqual(returned, f.read())
            patch = FilePatch(delta_path)
            try:
                dc = DeltaCatalog(base_path, patch)
                self.assertEqual(dc.lookup(b"Archive", b"menu"),
                                 "新菜单".encode())
                dc.materialize(rebuilt_path)
                dc.close()
            finally:
                patch.close()
            with open(rebuilt_path, "rb") as f:
                self.assertEqual(f.read(), target_mo)
            with open(rebuilt_path, "rb") as f:
                Catalog(f).validate()


class AcceptanceShapeTests(unittest.TestCase):
    """Reduced-scale mirror of the task's ~8200-entry acceptance workload."""

    N_REG = 1400
    BULK_N = 6
    BULK_SIZE = 64 * 1024
    NEW_BIG_SIZE = 40 * 1024

    def build_shape(self, order="<"):
        base, target = {}, {}
        base[b""] = target[b""] = b"Content-Type: text/plain; charset=UTF-8\n"
        for i in range(self.N_REG):
            key = f"msg{i:06d}".encode()
            value = f"value-{i:06d}".encode()
            base[key] = value
            target[key] = value
        for i in range(self.BULK_N):
            row = hard_bytes(2000 + i, self.BULK_SIZE)
            key = f"bulk{i:02d}".encode()
            base[key] = row
            target[key] = row
        ctx = b"menu\x04Archive"
        base[ctx] = b"old-context"
        target[ctx] = b"new-context"
        base[b"state-key"] = b"present"
        target[b"state-key"] = b""
        for key in (b"bbb-del-01", b"mmm-del-02", b"yyy-del-03"):
            base[key] = b"deleted"
        adds = {b"aaa-add-01": b"a1", b"mmm-add-02": b"a2", b"zzz-add-03": b"a3"}
        target.update(adds)
        big = hard_bytes(909, self.NEW_BIG_SIZE)
        target[b"new-bulk-040k"] = big
        return build_mo(base, order), build_mo(target, order), adds, big

    def test_delta_size_and_per_lookup_byte_budget(self):
        base_mo, target_mo, adds, big = self.build_shape("<")
        delta = build_delta(base_mo, target_mo, io.BytesIO())
        self.assertLessEqual(len(delta), 128 * 1024)

        scenarios = [
            (b"Archive", b"menu", b"new-context"),
            (b"mmm-del-02", None, None),
            (b"state-key", None, b""),
        ]
        for key, ctx, expected in scenarios:
            base_counter = CountingBase(base_mo)
            patch_counter = CountingPatch(delta)
            dc = DeltaCatalog(base_counter, patch_counter)
            result = dc.lookup(key, ctx)
            total = base_counter.bytes_read + patch_counter.bytes_read
            self.assertLessEqual(total, 32 * 1024,
                                 f"{key!r} read {total} bytes")
            if expected is None:
                self.assertIsNone(result)
            else:
                self.assertEqual(result, expected)
            dc.close()

        # The large new row is served correctly through the delta.
        dc = DeltaCatalog(io.BytesIO(base_mo), CountingPatch(delta))
        self.assertEqual(dc.lookup(b"new-bulk-040k"), big)
        for i in range(self.BULK_N):
            row = dc.lookup(f"bulk{i:02d}".encode())
            self.assertEqual(len(row), self.BULK_SIZE)
        dc.close()

    def test_transport_cap_truncates_long_value_but_other_keys_retry(self):
        base_mo, target_mo, adds, big = self.build_shape("<")
        delta = build_delta(base_mo, target_mo, io.BytesIO())
        patch = MeterPatch(delta)
        dc = DeltaCatalog(CountingBase(base_mo), patch)

        patch.arm(32 * 1024)
        with self.assertRaises(InvalidCatalog) as caught:
            dc.lookup(b"new-bulk-040k")
        self.assertIn("truncat", str(caught.exception).lower())

        # Same instance, same quota: a tiny new entry still resolves.
        patch.arm(32 * 1024)
        self.assertEqual(dc.lookup(b"mmm-add-02"), adds[b"mmm-add-02"])

        # Full transport restored: the long translation is retryable.
        patch.disarm()
        self.assertEqual(dc.lookup(b"new-bulk-040k"), big)
        dc.close()

    def test_transport_exception_is_invalid_and_retryable(self):
        base_mo, target_mo, adds, big = self.build_shape("<")
        delta = build_delta(base_mo, target_mo, io.BytesIO())
        patch = MeterPatch(delta, raising=True)
        dc = DeltaCatalog(io.BytesIO(base_mo), patch)
        patch.arm(32 * 1024)
        with self.assertRaises(InvalidCatalog):
            dc.lookup(b"new-bulk-040k")
        patch.disarm()
        self.assertEqual(dc.lookup(b"new-bulk-040k"), big)
        self.assertEqual(dc.lookup(b"aaa-add-01"), adds[b"aaa-add-01"])
        dc.close()

    def test_materialize_under_short_reads_both_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                base_mo, target_mo, adds, big = self.build_shape(order)
                delta = build_delta(base_mo, target_mo, io.BytesIO())
                dc = DeltaCatalog(CountingBase(base_mo),
                                  CountingPatch(delta, chunk=1))
                self.assertEqual(dc.lookup(b"Archive", b"menu"),
                                 b"new-context")
                self.assertEqual(dc.lookup(b"state-key"), b"")
                self.assertIsNone(dc.lookup(b"yyy-del-03"))
                self.assertEqual(dc.lookup(b"new-bulk-040k"), big)
                out = io.BytesIO()
                dc.materialize(out)
                self.assertEqual(out.getvalue(), target_mo)
                dc.close()

    def test_builder_rejects_truncated_and_noncanonical_then_accepts(self):
        base_mo, target_mo, _adds, _big = self.build_shape("<")
        sink = io.BytesIO()
        with self.assertRaises(InvalidCatalog):
            build_delta(base_mo, target_mo[:-1], sink)
        self.assertEqual(sink.getvalue(), b"")
        with self.assertRaises(InvalidCatalog):
            build_delta(base_mo[:-10], target_mo, io.BytesIO())

        # Trailing byte violates the no-gap/no-trailing-byte profile.
        with self.assertRaises(InvalidCatalog):
            build_delta(base_mo, target_mo + b"\x00", io.BytesIO())

        # A valid Catalog that still carries a hash table is outside the
        # fixed-layout profile.
        hashed = bytearray(target_mo)
        hash_offset = len(target_mo)
        hashed += b"\x00" * 16  # hash table storage
        struct.pack_into("<I", hashed, 20, 4)
        struct.pack_into("<I", hashed, 24, hash_offset)
        Catalog(io.BytesIO(bytes(hashed))).validate()  # precondition: readable
        with self.assertRaises(InvalidCatalog):
            build_delta(base_mo, bytes(hashed), io.BytesIO())

        # Complete input is accepted again after every rejection.
        ok = io.BytesIO()
        delta = build_delta(base_mo, target_mo, ok)
        self.assertTrue(delta.startswith(b"DMODLT01"))
        self.assertEqual(ok.getvalue(), delta)


if __name__ == "__main__":
    unittest.main()
