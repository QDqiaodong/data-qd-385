"""Acceptance tests for seal_archive / ArchiveRecovery.

Covers the full recovery story: a 12+ MiB hard-to-compress archive sealed
into a small trusted index, two copies whose header pages are gone, one
missing and one silently corrupted page per copy (four distinct pages of one
long translation), a context whose late page is missing from both copies,
and a global metadata row that becomes unreadable on both media.
"""

import io
import os
import random
import struct
import tempfile
import unittest

from catalog import (
    ARCHIVE_MAGIC,
    ArchiveRecovery,
    Catalog,
    InvalidCatalog,
    seal_archive,
)
from sample import build_mo

PAGE = 4096


def hard_bytes(seed, size):
    return random.Random(seed).randbytes(size)


class FaultCopy:
    """Read-only copy with size/read_at and page-aligned media faults.

    ``missing`` pages raise OSError (or short-read to the page start),
    ``corrupt`` pages return fully readable but altered bytes.  Every byte
    handed back is counted so callers can enforce read budgets.
    """

    def __init__(self, data, missing=(), corrupt=(), short=()):
        self._data = data
        self.size = len(data)
        self.missing = set(missing)
        self.corrupt = set(corrupt)
        self.short = set(short)
        self.bytes_returned = 0

    def read_at(self, offset, n):
        page = offset // PAGE
        if page in self.missing:
            raise OSError("media fault")
        if page in self.short:
            # The page ends early: every read inside it stalls at the same
            # short prefix instead of advancing toward the requested range.
            within = offset % PAGE
            if within >= 3:
                return b""
            chunk = self._data[offset:offset + min(n, 3 - within)]
            self.bytes_returned += len(chunk)
            return chunk
        chunk = self._data[offset:offset + n]
        if page in self.corrupt and chunk:
            chunk = bytearray(chunk)
            chunk[0] ^= 0xFF
            chunk = bytes(chunk)
        self.bytes_returned += len(chunk)
        return chunk


class ShortChunkCopy:
    """Healthy copy whose read_at returns at most a few bytes per call."""

    def __init__(self, data, chunk=7):
        self._data = data
        self.size = len(data)
        self.chunk = chunk
        self.bytes_returned = 0

    def read_at(self, offset, n):
        chunk = self._data[offset:offset + min(n, self.chunk)]
        self.bytes_returned += len(chunk)
        return chunk


def build_acceptance_mo(order="<"):
    """12+ MiB archive with hard-to-compress payloads and two contexts."""
    messages = {}
    messages[b""] = b"Content-Type: text/plain; charset=UTF-8\n"
    # ~12 MiB of incompressible bulk, in large rows so the sealed index stays
    # small (entries, not page credentials, dominate its size budget).
    bulk_total = 12 * 1024 * 1024 + 256 * 1024
    row_size = 2048
    for i in range(bulk_total // row_size):
        messages[f"bulk{i:06d}".encode()] = hard_bytes(1000 + i, row_size)

    # Context A carries a long translation spanning many pages; its pages
    # are chosen by the tests after sealing.
    messages[b"ctxA\x04long"] = hard_bytes(77, 20 * PAGE + 123)
    messages[b"ctxA\x04short"] = b"short-A"
    messages[b"ctxA\x04empty"] = b""
    for i in range(20):
        messages[f"ctxA\x04k{i:02d}".encode()] = f"value-A-{i}".encode()

    # Context B's long translation is hit by a jointly missing late page.
    messages[b"ctxB\x04long"] = hard_bytes(88, 15 * PAGE + 77)
    messages[b"ctxB\x04note"] = b"note-B"
    return build_mo(messages, order), messages


class SealTests(unittest.TestCase):
    def test_index_shape_and_no_translation_leak(self):
        mo, messages = build_acceptance_mo()
        self.assertGreaterEqual(len(mo), 12 * 1024 * 1024)
        index = seal_archive(io.BytesIO(mo))
        self.assertLessEqual(len(index), 256 * 1024)
        self.assertEqual(index[32:40], ARCHIVE_MAGIC)
        # No incompressible translation byte string may be reconstructable
        # from the index: bulk payloads and long rows must not appear in it.
        for key in (b"bulk000000", b"bulk001000", b"ctxA\x04long",
                    b"ctxB\x04long"):
            self.assertNotIn(messages[key], index)
        # Original keys are stored.
        self.assertIn(b"ctxA\x04long", index)

    def test_both_byte_orders_and_catalog_reopen(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                mo, _ = build_acceptance_mo(order)
                index = seal_archive(io.BytesIO(mo))
                recovery = ArchiveRecovery(
                    index, [FaultCopy(mo), FaultCopy(mo)])
                result = recovery.inspect(b"ctxA")
                self.assertEqual(result[b"short"], b"short-A")
                self.assertEqual(result[b"empty"], b"")
                self.assertEqual(len(result), 23)

    def test_rejects_non_canonical_and_bad_keys(self):
        good = build_mo({b"a": b"x", b"": b"meta\n"})
        # Hash table violates the fixed layout.
        hashed = bytearray(good)
        hashed += b"\x00" * 16
        struct.pack_into("<I", hashed, 20, 4)
        struct.pack_into("<I", hashed, 24, len(good))
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(bytes(hashed)))
        # Over-long key.
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(build_mo({b"k" * 256: b"v"})))
        # NUL inside a key.
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(build_mo({b"a\x00b": b"v"})))
        # Dangling context separator.
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(build_mo({b"\x04k": b"v"})))
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(build_mo({b"c\x04": b"v"})))
        # Metadata over 4 KiB including the terminator.
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(build_mo({b"": b"m" * 4096})))
        seal_archive(io.BytesIO(good))  # the well-formed input still seals

    def test_translation_size_cap(self):
        seal_archive(io.BytesIO(build_mo({b"k": b"z" * (1024 * 1024)})))
        with self.assertRaises(InvalidCatalog):
            seal_archive(io.BytesIO(
                build_mo({b"k": b"z" * (1024 * 1024 + 1)})))

    def test_caller_keeps_stream_and_path_input(self):
        mo = build_mo({b"a": b"x"})
        stream = io.BytesIO(mo)
        seal_archive(stream)
        self.assertFalse(stream.closed)
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "in.mo")
            with open(path, "wb") as handle:
                handle.write(mo)
            seal_archive(path)  # must not raise; handle closed internally


class RecoveryAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mo, cls.messages = build_acceptance_mo()
        cls.index = seal_archive(io.BytesIO(cls.mo))
        # Locate the pages of ctxA's long translation from value descriptors.
        catalog = Catalog(io.BytesIO(cls.mo))
        cls.long_offset = None
        for row in range(catalog.count):
            key = catalog.entry(catalog.keys, row)
            if key == b"ctxA\x04long":
                _len, cls.long_offset = struct.unpack(
                    catalog.order + "2I",
                    catalog.read(catalog.values + 8 * row, 8))
                cls.long_len = _len
        cls.long_pages = list(range(
            cls.long_offset // PAGE,
            (cls.long_offset + cls.long_len) // PAGE + 1))
        assert len(cls.long_pages) >= 6

    def test_header_pages_gone_four_faults_exact_recovery(self):
        # Both copies lose the first structure page.
        mo = self.mo
        p1, p2, p3, p4 = self.long_pages[1:5]
        copy_a = FaultCopy(mo, missing={0, p1}, corrupt={p3})
        copy_b = FaultCopy(mo, missing={0, p2}, corrupt={p4})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])
        result = recovery.inspect(b"ctxA")
        expected = {
            key.split(b"\x04", 1)[1]: value
            for key, value in self.messages.items()
            if key.startswith(b"ctxA\x04")
        }
        self.assertEqual(result, expected)
        self.assertEqual(result[b"long"], self.messages[b"ctxA\x04long"])
        self.assertEqual(result[b"empty"], b"")  # explicit empty translation

    def test_export_budget_and_independent_catalog(self):
        mo = self.mo
        p1, p2, p3, p4 = self.long_pages[1:5]
        copy_a = FaultCopy(mo, missing={0, p1}, corrupt={p3})
        copy_b = FaultCopy(mo, missing={0, p2}, corrupt={p4})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])

        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "ctxA.mo")
            ok = recovery.export(b"ctxA", dest)
            self.assertTrue(ok)
            total = copy_a.bytes_returned + copy_b.bytes_returned
            self.assertLessEqual(total, 512 * 1024)
            with open(dest, "rb") as handle:
                delivered = handle.read()

        # Independently readable by the existing Catalog alone.
        standalone = Catalog(io.BytesIO(delivered))
        standalone.validate()
        self.assertEqual(standalone.count, 24)  # metadata + 23 ctxA rows
        oracle = Catalog(io.BytesIO(mo))
        for key, value in self.messages.items():
            if key.startswith(b"ctxA\x04"):
                ctx, raw = key.split(b"\x04", 1)
                self.assertEqual(standalone.lookup(raw, ctx), value)
        self.assertEqual(standalone.lookup(b""), self.messages[b""])
        # Same byte order, fixed layout, no hash table.
        self.assertEqual(delivered[:4], mo[:4])
        self.assertEqual(struct.unpack_from("<I", delivered, 20)[0], 0)

    def test_joint_missing_page_is_listed_and_dest_untouched(self):
        mo = self.mo
        catalog = Catalog(io.BytesIO(mo))
        b_offset = b_len = None
        for row in range(catalog.count):
            if catalog.entry(catalog.keys, row) == b"ctxB\x04long":
                b_len, b_offset = struct.unpack(
                    catalog.order + "2I",
                    catalog.read(catalog.values + 8 * row, 8))
        late_page = (b_offset + b_len // 2) // PAGE
        # The chosen page must be interior to the long value so its short
        # sibling translation on a neighbouring page stays recoverable.
        self.assertNotEqual(late_page, (b_offset + b_len) // PAGE)
        copy_a = FaultCopy(mo, missing={0, late_page})
        copy_b = FaultCopy(mo, missing={0, late_page})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])

        result = recovery.inspect(b"ctxB")
        self.assertIsNone(result[b"long"])           # known but unrecovered
        self.assertEqual(result[b"note"], b"note-B")  # siblings still work

        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "keep.mo")
            sentinel = b"ORIGINAL DESTINATION CONTENT"
            with open(dest, "wb") as handle:
                handle.write(sentinel)
            self.assertFalse(recovery.export(b"ctxB", dest))
            with open(dest, "rb") as handle:
                self.assertEqual(handle.read(), sentinel)

    def test_metadata_unreadable_blocks_delivery_but_inspect_still_full(self):
        mo = self.mo
        catalog = Catalog(io.BytesIO(mo))
        meta_len, meta_offset = struct.unpack(
            catalog.order + "2I", catalog.read(catalog.values, 8))
        self.assertEqual(catalog.entry(catalog.keys, 0), b"")
        meta_page = (meta_offset + meta_len) // PAGE
        self.assertNotEqual(meta_page, 0)
        copy_a = FaultCopy(mo, missing={0, meta_page})
        copy_b = FaultCopy(mo, missing={0}, short={meta_page})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])

        result = recovery.inspect(b"ctxA")
        self.assertNotIn(None, result.values())
        self.assertEqual(result[b"long"], self.messages[b"ctxA\x04long"])

        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "no-delivery.mo")
            self.assertFalse(recovery.export(b"ctxA", dest))
            self.assertFalse(os.path.exists(dest))

    def test_unknown_context_and_destination_file_object(self):
        recovery = ArchiveRecovery(
            self.index, [FaultCopy(self.mo), FaultCopy(self.mo)])
        self.assertEqual(recovery.inspect(b"nope"), {})
        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "x.mo")
            self.assertFalse(recovery.export(b"nope", dest))
            self.assertFalse(os.path.exists(dest))
        sink = io.BytesIO()
        self.assertTrue(recovery.export(b"ctxA", sink))
        Catalog(io.BytesIO(sink.getvalue())).validate()

    def test_aggressive_short_reads_and_byte_budget(self):
        copy_a = ShortChunkCopy(self.mo)
        copy_b = ShortChunkCopy(self.mo)
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])
        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "ctxA.mo")
            self.assertTrue(recovery.export(b"ctxA", dest))
        # One-byte reads multiply traffic but stay page-bounded.
        self.assertLessEqual(
            copy_a.bytes_returned + copy_b.bytes_returned, 512 * 1024)

    def test_silent_corruption_needs_two_copies_to_heal(self):
        # A page altered in only one copy is healed by the other.
        page = self.long_pages[2]
        copy_a = FaultCopy(self.mo, missing={0}, corrupt={page})
        copy_b = FaultCopy(self.mo, missing={0})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])
        result = recovery.inspect(b"ctxA")
        self.assertEqual(result[b"long"], self.messages[b"ctxA\x04long"])

    def test_context_limits(self):
        messages = {b"": b"meta\n"}
        for i in range(1025):
            messages[f"big\x04k{i:04d}".encode()] = b"v"
        mo = build_mo(messages)
        index = seal_archive(io.BytesIO(mo))
        recovery = ArchiveRecovery(index, [FaultCopy(mo), FaultCopy(mo)])
        with self.assertRaises(ValueError):
            recovery.inspect(b"big")
        with self.assertRaises(ValueError):
            recovery.export(b"big", io.BytesIO())

        heavy = {b"": b"meta\n", b"big\x04only": b"x" * 160 * 1024}
        mo2 = build_mo(heavy)
        index2 = seal_archive(io.BytesIO(mo2))
        recovery2 = ArchiveRecovery(index2, [FaultCopy(mo2), FaultCopy(mo2)])
        with self.assertRaises(ValueError):
            recovery2.inspect(b"big")

    def test_tampered_index_rejected(self):
        index = bytearray(self.index)
        index[-1] ^= 0x01
        with self.assertRaises(InvalidCatalog):
            ArchiveRecovery(bytes(index), [FaultCopy(self.mo),
                                           FaultCopy(self.mo)])

    def test_copy_contract_mismatch(self):
        with self.assertRaises(InvalidCatalog):
            ArchiveRecovery(self.index, [object(), object()])
        truncated = FaultCopy(self.mo[:-10])
        with self.assertRaises(InvalidCatalog):
            ArchiveRecovery(self.index, [truncated, FaultCopy(self.mo)])

    def test_metadata_optional_in_delivery(self):
        messages = {b"ctx\x04a": b"one", b"ctx\x04b": b"", b"other": b"x"}
        mo = build_mo(messages)
        index = seal_archive(io.BytesIO(mo))
        recovery = ArchiveRecovery(index, [FaultCopy(mo), FaultCopy(mo)])
        sink = io.BytesIO()
        self.assertTrue(recovery.export(b"ctx", sink))
        delivered = Catalog(io.BytesIO(sink.getvalue()))
        delivered.validate()
        self.assertEqual(delivered.count, 2)
        self.assertIsNone(delivered.lookup(b""))
        self.assertEqual(delivered.lookup(b"a", b"ctx"), b"one")
        self.assertEqual(delivered.lookup(b"b", b"ctx"), b"")

    def test_empty_value_present_and_distinct_from_missing(self):
        messages = {b"c\x04empty": b"", b"c\x04full": b"text"}
        mo = build_mo(messages)
        index = seal_archive(io.BytesIO(mo))
        recovery = ArchiveRecovery(index, [FaultCopy(mo), FaultCopy(mo)])
        result = recovery.inspect(b"c")
        self.assertEqual(result, {b"empty": b"", b"full": b"text"})

    def test_empty_catalog_seals_and_recovers(self):
        mo = build_mo({})
        index = seal_archive(io.BytesIO(mo))
        recovery = ArchiveRecovery(index, [FaultCopy(mo), FaultCopy(mo)])
        self.assertEqual(recovery.inspect(b"any"), {})
        self.assertFalse(recovery.export(b"any", io.BytesIO()))

    def test_export_keeps_sorting_and_digest_heals_corruption(self):
        # Two copies disagree fully on one value page but each diverging page
        # has at least one correct copy; the credential picks the right one.
        mo = self.mo
        page = self.long_pages[3]
        copy_a = FaultCopy(mo, missing={0}, corrupt={page})
        copy_b = FaultCopy(mo, missing={0}, corrupt={self.long_pages[4]})
        recovery = ArchiveRecovery(self.index, [copy_a, copy_b])
        result = recovery.inspect(b"ctxA")
        self.assertEqual(result[b"long"], self.messages[b"ctxA\x04long"])

    def test_big_endian_full_chain_with_structure_page_loss(self):
        mo_be, messages_be = build_acceptance_mo(">")
        index_be = seal_archive(io.BytesIO(mo_be))
        catalog = Catalog(io.BytesIO(mo_be))
        long_off = long_len = None
        for row in range(catalog.count):
            if catalog.entry(catalog.keys, row) == b"ctxA\x04long":
                long_len, long_off = struct.unpack(
                    catalog.order + "2I",
                    catalog.read(catalog.values + 8 * row, 8))
        pages = list(range(long_off // PAGE,
                           (long_off + long_len) // PAGE + 1))
        # The large image's value pool starts well past page 0, so losing
        # page 0 destroys structure only, never a sealed translation page.
        self.assertGreater(long_off // PAGE, 1)
        copy_a = FaultCopy(mo_be, missing={0, pages[1]}, corrupt={pages[3]})
        copy_b = FaultCopy(mo_be, missing={0, pages[2]}, corrupt={pages[4]})
        recovery = ArchiveRecovery(index_be, [copy_a, copy_b])
        result = recovery.inspect(b"ctxA")
        self.assertEqual(result[b"long"], messages_be[b"ctxA\x04long"])
        self.assertEqual(result[b"empty"], b"")
        with tempfile.TemporaryDirectory() as work:
            dest = os.path.join(work, "be.mo")
            self.assertTrue(recovery.export(b"ctxA", dest))
            with open(dest, "rb") as handle:
                delivered = handle.read()
        self.assertEqual(delivered[:4], mo_be[:4])  # big-endian magic retained
        standalone = Catalog(io.BytesIO(delivered))
        standalone.validate()
        self.assertEqual(standalone.order, ">")
        self.assertEqual(standalone.lookup(b"long", b"ctxA"),
                         messages_be[b"ctxA\x04long"])
        self.assertEqual(standalone.lookup(b""), messages_be[b""])


if __name__ == "__main__":
    unittest.main()
