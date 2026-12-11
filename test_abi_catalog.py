"""Tests for AbiCatalog: per-ABI lookups and legacy-catalog releases.

The fixtures use a real revision-0.1 layout (48-byte header, sysdep segment
table, sysdep string records and shared static spans).  A short-read stream
counts every byte handed back so the read budget of the acceptance geometry
can be asserted.
"""

import io
import os
import struct
import tempfile
import unittest

from abi_fixture import SEGMENTS_END, build_sysdep_mo
from catalog import AbiCatalog, Catalog, InvalidCatalog
from sample import build_mo

META = b"Content-Type: text/plain; charset=UTF-8\n"
PROFILES = {
    "arm64": {b"PRIu32": b"u", b"PRIu64": b"lu"},
    "x86_64": {b"PRIu32": b"lu", b"PRIu64": b"llu"},
    "riscv": {b"PRIu32": b"u", b"PRIu64": b"llu"},
}


class ShortStream:
    """Seekable stream with caller-owned bytes and positive short reads."""

    def __init__(self, data, chunk=997):
        self._data = data
        self._pos = 0
        self.chunk = chunk
        self.returned = 0
        self.closed = False

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = len(self._data) + offset
        return self._pos

    def tell(self):
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self._data) - self._pos
        take = max(0, min(n, self.chunk, len(self._data) - self._pos))
        if not take:
            return b""
        out = self._data[self._pos:self._pos + take]
        self._pos += take
        self.returned += take
        return out

    def close(self):
        self.closed = True


def simple_catalog(entries, segments=(b"PRIu32",), meta=META, order="<",
                   static_rows=None):
    return build_sysdep_mo(entries, list(segments), meta=meta, order=order,
                           static_rows=static_rows)


class ConstructionTests(unittest.TestCase):
    def test_both_byte_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                data = simple_catalog(
                    [([("s", b"a"), ("r", b"PRIu32")], [("s", b"v")])],
                    order=order, static_rows=[(b"plain", b"P")])
                cat = AbiCatalog(ShortStream(data), PROFILES)
                self.assertEqual(cat.lookup("arm64", b"au"), b"v")
                self.assertEqual(cat.lookup("arm64", b"plain"), b"P")

    def test_revision_zero_is_accepted(self):
        data = build_mo({b"": META, b"plain": b"P"})
        cat = AbiCatalog(io.BytesIO(data), {"arm64": {}})
        self.assertEqual(cat.lookup("arm64", b"plain"), b"P")

    def test_unknown_and_unsupported_revisions(self):
        for revision in (2, 0x00010000, 0x00020000, 0x00020001, 0x00000102):
            with self.subTest(revision=revision):
                data = bytearray(build_mo({b"k": b"v"}))
                struct.pack_into("<I", data, 4, revision)
                with self.assertRaises(InvalidCatalog):
                    AbiCatalog(io.BytesIO(bytes(data)), {"a": {}})

    def test_oversized_catalog(self):
        data = build_mo({b"k": b"v"})
        data = data + b"\x00" * (24 * 1024 * 1024 + 1 - len(data))
        with self.assertRaisesRegex(InvalidCatalog, "24 MiB"):
            AbiCatalog(io.BytesIO(data), {"a": {}})

    def test_bad_magic_and_truncation(self):
        with self.assertRaises(InvalidCatalog):
            AbiCatalog(io.BytesIO(b"not a catalog"), {"a": {}})
        data = build_mo({b"": META, b"k": b"v"})
        cat = AbiCatalog(ShortStream(data[:-2]), {"a": {}})
        with self.assertRaises(InvalidCatalog):
            cat.lookup("a", b"k")

    def test_parameter_checks(self):
        data = simple_catalog([])
        bad = [
            None,
            {},
            {"a": {}, "b": {}, "c": {}, "d": {}, "e": {}, "f": {}, "g": {},
             "h": {}, "i": {}},
            {"": {}},
            {"a" * 33: {}},
            {"a\x00": {}},
            {"a": [], },
            {"a": {b"": b"x"}},
            {"a": {b"\x00": b"x"}},
            {"a": {b"PRIu32": b""}},
            {"a": {b"PRIu32": b"\x04"}},
            {"a": {b"PRIu32": "u"}},
        ]
        for profiles in bad:
            with self.subTest(profiles=profiles):
                with self.assertRaises(ValueError):
                    AbiCatalog(io.BytesIO(data), profiles)

    def test_malformed_sysdep_tables_rejected(self):
        # Unknown segment reference.
        good = bytearray(simple_catalog(
            [([("s", b"a"), ("r", b"PRIu32")], [("s", b"v")])]))
        nseg, segoff, nsys, ooff, toff = struct.unpack("<5I", good[28:48])
        first = struct.unpack("<I", good[ooff:ooff + 4])[0]
        struct.pack_into("<I", good, first + 4 + 8 + 4, 5)
        with self.assertRaisesRegex(InvalidCatalog, "reference"):
            AbiCatalog(io.BytesIO(bytes(good)), PROFILES)
        # Missing NUL on the final static segment.
        bad = bytearray(simple_catalog(
            [([("s", b"a"), ("r", b"PRIu32")], [("s", b"v")])],
            static_rows=[(b"plain", b"P")]))
        nseg, segoff, nsys, ooff, toff = struct.unpack("<5I", bad[28:48])
        first = struct.unpack("<I", bad[ooff:ooff + 4])[0]
        base = struct.unpack("<I", bad[first:first + 4])[0]
        total = 0
        pos = first + 4
        while True:
            size, ref = struct.unpack("<2I", bad[pos:pos + 8])
            total += size
            pos += 8
            if ref == SEGMENTS_END:
                break
        bad[base + total - 1] = ord("x")
        with self.assertRaisesRegex(InvalidCatalog, "terminator"):
            AbiCatalog(io.BytesIO(bytes(bad)), PROFILES)
        # Truncated sysdep segment name descriptor.
        bad = bytearray(simple_catalog(
            [([("s", b"a"), ("r", b"PRIu32")], [("s", b"v")])]))
        struct.pack_into("<I", bad, 28, 0x7FFFFFFF)
        with self.assertRaises(InvalidCatalog):
            AbiCatalog(io.BytesIO(bytes(bad)), PROFILES)


class LookupTests(unittest.TestCase):
    def build(self, order="<"):
        return simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"A-"), ("r", b"PRIu32")]),
                ([("s", b"only"), ("r", b"PRIu64")], [("s", b"LONG")]),
                ([("s", b"syn"), ("r", b"PRIu32")], [("s", b"system")]),
                ([("s", b"ctx"), (("s", b""))], [("s", b"bad")]),
            ][:3],
            segments=(b"PRIu32", b"PRIu64"), order=order,
            static_rows=[(b"synu", b"plain-syn"), (b"context\x04key", b"ck")])

    def test_expansion_per_abi(self):
        cat = AbiCatalog(ShortStream(self.build()), PROFILES)
        self.assertEqual(cat.lookup("arm64", b"au"), b"A-u")
        self.assertEqual(cat.lookup("x86_64", b"alu"), b"A-lu")
        self.assertIsNone(cat.lookup("arm64", b"alu"))
        self.assertEqual(cat.lookup("x86_64", b"onlyllu"), b"LONG")
        self.assertIsNone(cat.lookup("arm64", b"onlyllu"))

    def test_system_rows_win_and_missing_abi_falls_back(self):
        cat = AbiCatalog(ShortStream(self.build()), PROFILES)
        self.assertEqual(cat.lookup("arm64", b"synu"), b"system")
        self.assertEqual(cat.lookup("x86_64", b"onlyllu"), b"LONG")
        # A profile without PRIu64 cannot use that system row at all.
        minimal = AbiCatalog(ShortStream(self.build()), {"min": {}})
        self.assertIsNone(minimal.lookup("min", b"onlyllu"))
        self.assertEqual(minimal.lookup("min", b"synu"), b"plain-syn")

    def test_plain_context_and_empty(self):
        cat = AbiCatalog(ShortStream(self.build()), PROFILES)
        self.assertEqual(cat.lookup("arm64", b"key", b"context"), b"ck")
        self.assertIsNone(cat.lookup("arm64", b"key"))
        self.assertIsNone(cat.lookup("arm64", b"absent"))

    def test_explicit_empty_sysdep_translation(self):
        data = simple_catalog(
            [([("s", b"emp"), ("r", b"PRIu32")], [("s", b"")])],
            segments=(b"PRIu32",))
        cat = AbiCatalog(ShortStream(data), PROFILES)
        self.assertEqual(cat.lookup("arm64", b"empu"), b"")

    def test_request_validation(self):
        cat = AbiCatalog(ShortStream(self.build()), PROFILES)
        for abi, key, context in (
                ("nope", b"a", None),
                (b"arm64", b"a", None),
                ("arm64", "a", None),
                ("arm64", b"", None),
                ("arm64", b"a\x00b", None),
                ("arm64", b"a\x04b", None),
                ("arm64", b"a" * 256, None),
                ("arm64", b"a", b""),
                ("arm64", b"a", b"c\x04d"),
                ("arm64", b"a", "ctx"),
                ("arm64", b"a", b"c" * 256),
        ):
            with self.subTest(abi=abi, key=key, context=context):
                with self.assertRaises(ValueError):
                    cat.lookup(abi, key, context)

    def test_ambiguous_only_poisons_that_abi_and_key(self):
        data = simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"one")]),
                ([("s", b"a"), ("r", b"PRIu64")], [("s", b"two")]),
                ([("s", b"ok")], [("s", b"fine")]),
            ],
            segments=(b"PRIu32", b"PRIu64"))
        profiles = {"merged": {b"PRIu32": b"u", b"PRIu64": b"u"},
                    "split": {b"PRIu32": b"u", b"PRIu64": b"lu"}}
        cat = AbiCatalog(ShortStream(data), profiles)
        with self.assertRaises(InvalidCatalog):
            cat.lookup("merged", b"au")
        self.assertEqual(cat.lookup("merged", b"ok"), b"fine")
        self.assertEqual(cat.lookup("split", b"au"), b"one")
        with self.assertRaises(InvalidCatalog):
            cat.lookup("merged", b"au")

    def test_equal_duplicate_rows_merge(self):
        data = simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"same")]),
                ([("s", b"a"), ("r", b"PRIu64")], [("s", b"same")]),
            ],
            segments=(b"PRIu32", b"PRIu64"))
        cat = AbiCatalog(ShortStream(data),
                         {"merged": {b"PRIu32": b"u", b"PRIu64": b"u"}})
        self.assertEqual(cat.lookup("merged", b"au"), b"same")

    def test_context_qualified_sysdep_keys(self):
        data = simple_catalog(
            [([("s", b"menu\x04a"), ("r", b"PRIu32")], [("s", b"v")])])
        cat = AbiCatalog(ShortStream(data), PROFILES)
        self.assertEqual(cat.lookup("arm64", b"au", b"menu"), b"v")

    def test_caller_owns_stream(self):
        stream = ShortStream(simple_catalog([]))
        cat = AbiCatalog(stream, PROFILES)
        self.assertFalse(stream.closed)


class BigEndianTests(unittest.TestCase):
    """The same behaviour through a big-endian revision 0.1 catalog."""

    def build(self):
        return simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"one")]),
                ([("s", b"a"), ("r", b"PRIu64")], [("s", b"two")]),
                ([("s", b"only"), ("r", b"PRIu64")], [("s", b"LONG")]),
            ],
            segments=(b"PRIu32", b"PRIu64"), order=">",
            static_rows=[(b"au", b"PLAIN")])

    def test_missing_segment_falls_back_to_plain(self):
        cat = AbiCatalog(ShortStream(self.build()), {"min": {}})
        # No PRIu64: "only..." drops out entirely; "au" falls back to plain.
        self.assertIsNone(cat.lookup("min", b"onlyllu"))
        self.assertEqual(cat.lookup("min", b"au"), b"PLAIN")

    def test_single_key_ambiguity_is_isolated(self):
        data = simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"one")]),
                ([("s", b"a"), ("r", b"PRIu64")], [("s", b"two")]),
                ([("s", b"ok")], [("s", b"fine")]),
            ],
            segments=(b"PRIu32", b"PRIu64"), order=">")
        cat = AbiCatalog(ShortStream(data),
                         {"merged": {b"PRIu32": b"u", b"PRIu64": b"u"},
                          "split": {b"PRIu32": b"u", b"PRIu64": b"lu"}})
        with self.assertRaises(InvalidCatalog):
            cat.lookup("merged", b"au")
        self.assertEqual(cat.lookup("merged", b"ok"), b"fine")
        self.assertEqual(cat.lookup("split", b"au"), b"one")

    def test_bad_reference_rejected(self):
        good = bytearray(self.build())
        order = ">"
        nseg, segoff, nsys, ooff, toff = struct.unpack(order + "5I",
                                                       good[28:48])
        first = struct.unpack(order + "I", good[ooff:ooff + 4])[0]
        # First pair on the first original has the reference at +4+4.
        struct.pack_into(order + "I", good, first + 4 + 4, 9)
        with self.assertRaisesRegex(InvalidCatalog, "reference"):
            AbiCatalog(io.BytesIO(bytes(good)), {"a": {b"PRIu32": b"u",
                                                       b"PRIu64": b"lu"}})

    def test_bad_terminator_rejected(self):
        bad = bytearray(self.build())
        order = ">"
        nseg, segoff, nsys, ooff, toff = struct.unpack(order + "5I",
                                                       bad[28:48])
        first = struct.unpack(order + "I", bad[ooff:ooff + 4])[0]
        base = struct.unpack(order + "I", bad[first:first + 4])[0]
        total = 0
        pos = first + 4
        while True:
            size, ref = struct.unpack(order + "2I", bad[pos:pos + 8])
            total += size
            pos += 8
            if ref == SEGMENTS_END:
                break
        bad[base + total - 1] = ord("x")
        with self.assertRaises(InvalidCatalog):
            AbiCatalog(io.BytesIO(bytes(bad)), {"a": {}})


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def dest(self, name="out"):
        return os.path.join(self._tmp.name, name)

    def fixture(self):
        return simple_catalog(
            [
                ([("s", b"plain-"), ("r", b"PRIu32")], [("s", b"sys-a")]),
                ([("s", b"st-"), ("r", b"PRIx32")], [("s", b"state")]),
                ([("s", b"emp-"), ("r", b"PRIu64")], [("s", b"")]),
            ],
            segments=(b"PRIu32", b"PRIx32", b"PRIu64"), meta=META,
            static_rows=[
                (b"plain-target", b"PLAIN"),
                (b"emp-ty", b"FULL"),
                (b"a-only", b"A"), (b"b-only", b"B"),
                (b"c-only", b"C"), (b"d-only", b"D"),
                (b"unrequested", b"U"),
            ])

    PROFILES = {
        "a": {b"PRIu32": b"target", b"PRIx32": b"ate", b"PRIu64": b"ty"},
        "b": {b"PRIu32": b"other", b"PRIx32": b"ate", b"PRIu64": b"ty"},
        "c": {b"PRIu32": b"other", b"PRIu64": b"ty"},
        "d": {b"PRIu32": b"other", b"PRIx32": b"ate"},
    }

    REQUESTS = {
        "a": [(b"plain-target", None), (b"a-only", None)],
        "b": [(b"plain-target", None), (b"st-ate", None),
              (b"b-only", None)],
        "c": [(b"st-ate", None), (b"emp-ty", None), (b"c-only", None)],
        "d": [(b"emp-ty", None), (b"plain-target", None), (b"d-only", None)],
    }

    def read_back(self, directory, name):
        with open(os.path.join(directory, name), "rb") as handle:
            data = handle.read()
        cat = Catalog(io.BytesIO(data))
        cat.validate()
        return cat

    def test_release_roundtrip_and_metadata(self):
        cat = AbiCatalog(ShortStream(self.fixture()), self.PROFILES)
        requests = {"a": [(b"plain-target", None), (b"a-only", None)]}
        names = cat.release(requests, 1, self.dest())
        self.assertEqual(list(names), ["a"])
        back = self.read_back(self.dest(), names["a"])
        self.assertEqual(back.lookup(b"plain-target"), b"sys-a")
        self.assertEqual(back.lookup(b"a-only"), b"A")
        self.assertEqual(back.lookup(b""), META)
        self.assertIsNone(back.lookup(b"b-only"))
        self.assertIsNone(back.lookup(b"unrequested"))

    def test_conflict_chain_requires_two_files(self):
        cat = AbiCatalog(ShortStream(self.fixture()), self.PROFILES)
        # Sanity: the chain edges are real conflicts.
        self.assertNotEqual(cat.lookup("a", b"plain-target"),
                            cat.lookup("b", b"plain-target"))
        self.assertNotEqual(cat.lookup("b", b"st-ate"),
                            cat.lookup("c", b"st-ate"))
        self.assertNotEqual(cat.lookup("c", b"emp-ty"),
                            cat.lookup("d", b"emp-ty"))
        self.assertEqual(cat.lookup("c", b"st-ate"), None)
        self.assertEqual(cat.lookup("c", b"emp-ty"), b"")
        self.assertEqual(cat.lookup("d", b"emp-ty"), b"FULL")
        self.assertIsNone(cat.release(self.REQUESTS, 1, self.dest("one")))
        self.assertFalse(os.path.exists(self.dest("one")))
        names = cat.release(self.REQUESTS, 2, self.dest("two"))
        self.assertIsNotNone(names)
        self.assertEqual(len(set(names.values())), 2)
        for abi, keys in self.REQUESTS.items():
            back = self.read_back(self.dest("two"), names[abi])
            for key, context in keys:
                self.assertEqual(back.lookup(key, context),
                                 cat.lookup(abi, key, context),
                                 (abi, key))
        by_abi = {abi: self.read_back(self.dest("two"), names[abi])
                  for abi in names}
        for abi in names:
            others = [n for n in names if n != abi]
            self.assertEqual(by_abi[abi].lookup(
                (abi + "-only").encode()), abi.encode().upper())
            for other in others:
                if names[other] != names[abi]:
                    self.assertIsNone(
                        by_abi[abi].lookup((other + "-only").encode()))

    def test_disjoint_keys_and_shared_values_can_share(self):
        data = simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"one")]),
                ([("s", b"b"), ("r", b"PRIu64")], [("s", b"two")]),
                ([("s", b"c"), ("r", b"PRIx32")], [("s", b"three")]),
            ],
            segments=(b"PRIu32", b"PRIu64", b"PRIx32"))
        profiles = {"a": {b"PRIu32": b"u"},
                    "b": {b"PRIu64": b"lu"},
                    "c": {b"PRIx32": b"x"}}
        cat = AbiCatalog(ShortStream(data), profiles)
        names = cat.release({"a": [(b"au", None)],
                             "b": [(b"blu", None)],
                             "c": [(b"cx", None)]}, 1, self.dest())
        self.assertEqual(len(set(names.values())), 1)
        back = self.read_back(self.dest(), names["a"])
        self.assertEqual(back.lookup(b"au"), b"one")
        self.assertEqual(back.lookup(b"blu"), b"two")
        self.assertEqual(back.lookup(b"cx"), b"three")

    def test_identical_requests_share_one_file(self):
        cat = AbiCatalog(ShortStream(self.fixture()), {
            "a": {b"PRIu32": b"x", b"PRIx32": b"x", b"PRIu64": b"x"},
            "b": {b"PRIu32": b"x", b"PRIx32": b"x", b"PRIu64": b"x"},
        })
        names = cat.release(
            {"a": [(b"plain-target", None)], "b": [(b"plain-target", None)]},
            1, self.dest())
        self.assertEqual(len(set(names.values())), 1)

    def test_missing_and_empty_translations_survive(self):
        cat = AbiCatalog(ShortStream(self.fixture()), self.PROFILES)
        names = cat.release(
            {"a": [(b"plain-target", None)], "c": [(b"st-ate", None),
                                                   (b"emp-ty", None)]},
            2, self.dest())
        back_a = self.read_back(self.dest(), names["a"])
        back_c = self.read_back(self.dest(), names["c"])
        self.assertEqual(back_a.lookup(b"plain-target"), b"sys-a")
        self.assertIsNone(back_a.lookup(b"st-ate"))
        self.assertIsNone(back_c.lookup(b"st-ate"))
        self.assertEqual(back_c.lookup(b"emp-ty"), b"")

    def test_ambiguous_request_returns_none(self):
        data = simple_catalog(
            [
                ([("s", b"a"), ("r", b"PRIu32")], [("s", b"one")]),
                ([("s", b"a"), ("r", b"PRIu64")], [("s", b"two")]),
            ],
            segments=(b"PRIu32", b"PRIu64"))
        cat = AbiCatalog(ShortStream(data),
                         {"merged": {b"PRIu32": b"u", b"PRIu64": b"u"}})
        self.assertIsNone(cat.release({"merged": [(b"au", None)]}, 8,
                                      self.dest()))
        self.assertFalse(os.path.exists(self.dest()))

    def test_parameter_validation(self):
        cat = AbiCatalog(ShortStream(self.fixture()), self.PROFILES)
        bad_calls = [
            ({}, 1),
            ({"nope": [(b"plain-target", None)]}, 1),
            ({"a": []}, 1),
            ({"a": [(b"plain-target", None)] * 17}, 1),
            ({"a": [(b"plain-target", None)] * 2}, 1),
            ({"a": [(b"", None)]}, 1),
            ({"a": [(b"plain-target", b"")]}, 1),
            ({"a": [(b"plain-target",)]}, 1),
            ({"a": [(b"plain-target", None)]}, 0),
            ({"a": [(b"plain-target", None)]}, 9),
            ({"a": [(b"plain-target", None)]}, True),
        ]
        for requests, max_files in bad_calls:
            with self.subTest(requests=requests, max_files=max_files):
                with self.assertRaises(ValueError):
                    cat.release(requests, max_files, self.dest("bad"))

    def test_no_metadata_row_is_fine(self):
        data = simple_catalog([([("s", b"a")], [("s", b"v")])], meta=None)
        cat = AbiCatalog(ShortStream(data), {"a": {}})
        names = cat.release({"a": [(b"a", None)]}, 1, self.dest())
        back = self.read_back(self.dest(), names["a"])
        self.assertIsNone(back.lookup(b""))
        self.assertEqual(back.lookup(b"a"), b"v")
        self.assertEqual(back.validate(), 1)

    def test_release_writes_only_requested_translated_keys(self):
        cat = AbiCatalog(ShortStream(self.fixture()),
                         {"a": self.PROFILES["a"]})
        names = cat.release(
            {"a": [(b"plain-target", None), (b"a-only", None),
                   (b"absent-key", None)]}, 1, self.dest())
        back = self.read_back(self.dest(), names["a"])
        rows = {back.entry(back.keys, i): back.entry(back.values, i)
                for i in range(back.count)}
        self.assertEqual(rows, {b"": META, b"plain-target": b"sys-a",
                                b"a-only": b"A"})
        self.assertIsNone(back.lookup(b"absent-key"))

    def test_existing_destination_rejected(self):
        cat = AbiCatalog(ShortStream(self.fixture()), self.PROFILES)
        path = self.dest()
        os.mkdir(path)
        with self.assertRaises(ValueError):
            cat.release({"a": [(b"plain-target", None)]}, 1, path)


class AcceptanceGeometryTests(unittest.TestCase):
    """~8200 plain rows, 240 sysdep rows, 12 MiB of unrelated translations.

    Four ABIs request the same three keys, forming the conflict chain
    a-b-c-d (only {a,c} and {b,d} can share), so one file is impossible and
    two suffice:

    * ``k1``: ABI a's system row expands to the key of a plain row but its
      translation differs and shares the 320 KiB ``share-src`` bytes.
      c expands the same way; b and d fall back to the plain translation.
    * ``k2``: missing entry.  a and c supply the segment their row's
      translation needs and get a value; b and d lack it, the row drops out
      and the plain table has no ``k2`` row, so the answer is ``None``.
    * ``k3``: empty translation.  a and c get the system row's ``FULL``;
      b and d cannot use that row and fall back to the explicit empty plain
      translation.

    Every ABI also requests one key of its own (``only-x``), which must ship
    with that ABI's file.
    """

    S, T = b"PRIu32", b"PRIu64"
    PROFILES = {
        "a": {S: b"1", T: b"T"},
        "b": {S: b"2"},
        "c": {S: b"1", T: b"T"},
        "d": {S: b"2"},
    }
    KEY1, KEY2, KEY3 = b"k-1", b"k2", b"k3"
    REQUESTS = {
        "a": [(KEY1, None), (KEY2, None), (KEY3, None), (b"only-a", None)],
        "b": [(KEY1, None), (KEY2, None), (KEY3, None), (b"only-b", None)],
        "c": [(KEY1, None), (KEY2, None), (KEY3, None), (b"only-c", None)],
        "d": [(KEY1, None), (KEY2, None), (KEY3, None), (b"only-d", None)],
    }

    @classmethod
    def setUpClass(cls):
        static = [(b"k%05d" % i, b"v%05d" % i) for i in range(8190)]
        chunk = b"z" * (1020 * 1024)
        static.extend((b"bulk%02d" % i, chunk) for i in range(12))
        static.append((b"share-src", b"Q" * (320 * 1024)))
        static.append((b"k-1", b"PLAIN-K1"))
        static.append((b"k3", b""))
        for name in ("a", "b", "c", "d"):
            static.append((b"only-%s" % name.encode(), name.encode().upper()))
        entries = [
            # k1: expands to b"k-1" for a/c; translation reuses 320 KiB.
            ([("s", b"k-"), ("r", cls.S)], [("q", b"share-src")]),
            # k2: value only where T is provided; the plain table has no row.
            ([("s", b"k2")], [("s", b"M"), ("r", cls.T)]),
            # k3: system row only where T is provided; plain row is empty.
            ([("s", b"k3")], [("s", b"FULL"), ("r", cls.T)]),
        ]
        for i in range(237):
            entries.append(([("s", b"sys%03d" % i), ("r", cls.S)],
                            [("s", b"v")]))
        cls.data = build_sysdep_mo(entries, [cls.S, cls.T], meta=META,
                                   static_rows=static)
        assert len(cls.data) >= 12 * 1024 * 1024

    def test_chain(self):
        cat = AbiCatalog(ShortStream(self.data), self.PROFILES)
        a_k1 = cat.lookup("a", b"k-1")
        self.assertEqual(len(a_k1), 320 * 1024)
        self.assertEqual(cat.lookup("c", b"k-1"), a_k1)
        self.assertEqual(cat.lookup("b", b"k-1"), b"PLAIN-K1")
        self.assertEqual(cat.lookup("d", b"k-1"), b"PLAIN-K1")
        self.assertEqual(cat.lookup("a", b"k2"), b"MT")
        self.assertEqual(cat.lookup("c", b"k2"), b"MT")
        self.assertIsNone(cat.lookup("b", b"k2"))
        self.assertIsNone(cat.lookup("d", b"k2"))
        self.assertEqual(cat.lookup("a", b"k3"), b"FULLT")
        self.assertEqual(cat.lookup("c", b"k3"), b"FULLT")
        self.assertEqual(cat.lookup("b", b"k3"), b"")
        self.assertEqual(cat.lookup("d", b"k3"), b"")

    def test_short_read_budget_and_two_file_release(self):
        stream = ShortStream(self.data)
        cat = AbiCatalog(stream, self.PROFILES)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(cat.release(self.REQUESTS, 1,
                                          os.path.join(tmp, "no")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "no")))
            names = cat.release(self.REQUESTS, 2, os.path.join(tmp, "yes"))
            self.assertIsNotNone(names)
            self.assertEqual(len(set(names.values())), 2)
            for abi, keys in self.REQUESTS.items():
                path = os.path.join(tmp, "yes", names[abi])
                with open(path, "rb") as handle:
                    back = Catalog(io.BytesIO(handle.read()))
                back.validate()
                # Each ABI's own word ships with its own file.
                self.assertEqual(back.lookup(b"only-" + abi.encode()),
                                 abi.encode().upper())
                for key, context in keys:
                    self.assertEqual(back.lookup(key, context),
                                     cat.lookup(abi, key, context),
                                     (abi, key))
        self.assertLess(stream.returned, 512 * 1024)

    def test_read_budget_alone(self):
        """Construction plus the whole two-file release from a fresh object."""
        stream = ShortStream(self.data)
        with tempfile.TemporaryDirectory() as tmp:
            cat = AbiCatalog(stream, self.PROFILES)
            names = cat.release(self.REQUESTS, 2, os.path.join(tmp, "yes"))
            self.assertIsNotNone(names)
        self.assertLess(stream.returned, 512 * 1024)


if __name__ == "__main__":
    unittest.main()
