"""Tests for PluralCatalog: fallback plural lookups and device export.

Covers the restricted plural-rule grammar, per-form fallback between the
primary and fallback short-read catalogs, the losslessness gate of
``export_device`` and the ~8200-row / 12 MiB acceptance geometry with its
64 KiB read budget and 3 second export deadline.
"""

import gettext
import io
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from catalog import (  # noqa: E402
    Catalog,
    PluralCatalog,
)
import catalog as catalog_module  # noqa: E402
from sample import build_mo  # noqa: E402

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
READ_BUDGET = 64 * 1024
EXPORT_DEADLINE = 3.0

RULE = "n==900000001 ? 2 : n%2==0 ? 1 : 0"
META = ("Content-Type: text/plain; charset=UTF-8\n"
        "Plural-Forms: nplurals=3; plural=%s;\n" % RULE).encode()


def plural_mo(rows, order="<", meta=META):
    messages = {b"": meta}
    messages.update(rows)
    return build_mo(messages, order)


class ShortReadStream:
    """Seekable stream returning at most ``chunk`` bytes per read."""

    def __init__(self, data, chunk=997):
        self._data = data
        self._pos = 0
        self.chunk = chunk
        self.returned = 0

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = len(self._data) + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self._data) - self._pos
        take = min(n, self.chunk, len(self._data) - self._pos)
        if take <= 0:
            return b""
        out = self._data[self._pos:self._pos + take]
        self._pos += take
        self.returned += take
        return out


class PluralRuleParserTests(unittest.TestCase):
    """The restricted device grammar via ``export_device`` validation."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = os.path.join(self._tmp.name, "out.mo")
        meta = b"Content-Type: text/plain; charset=UTF-8\n" \
            b"Plural-Forms: nplurals=1; plural=0;\n"
        mo = plural_mo({b"ctx\x04a\x00as": b"one"}, meta=meta)
        self.catalog = PluralCatalog(io.BytesIO(mo), io.BytesIO(mo))

    def tearDown(self):
        self._tmp.cleanup()

    def export(self, nplurals, expression):
        return self.catalog.export_device(
            b"ctx", [(b"a", b"as")], nplurals, expression, self.dest)

    def test_valid_rules(self):
        valid = [
            (1, "0"),
            (2, "n==1 ? 0 : 1"),
            (2, "n!=1 ? 1 : 0"),
            (3, "n<2 ? 0 : n<=4 ? 1 : 2"),
            (2, "n>1 ? 1 : 0"),
            (2, "n>=2 ? 1 : 0"),
            (2, "(n==1) ? 0 : 1"),
            (2, "!(n==1) ? 0 : 1"),
            (2, "!((n==1)) ? 0 : 1"),
            (2, "n%2==0 ? 0 : 1"),
            (2, "n%600==1 && n%100!=11 ? 0 : 1"),
            (2, "(n==1 || n==3) && !(n==5) ? 0 : 1"),
            (4, "n==1 ? 0 : n==2 ? 1 : n==3 ? 2 : 3"),
            (2, "n==1000000000 ? 1 : 0"),
            (2, "n==10000000000 ? 1 : 0"),   # constant beyond legal counts
            (2, "  n==1  ?  0  :  1  "),      # surrounding whitespace
        ]
        for nplurals, expression in valid:
            with self.subTest(expression=expression):
                # The single row has one form; rules selecting form >= 1 for
                # some count legitimately fail the export completeness check.
                self.assertIsInstance(self.export(nplurals, expression), bool)

    def test_deep_nesting_at_limits(self):
        ternary = "n==1 ? 0 : n==2 ? 1 : n==3 ? 2 : n==4 ? 3 : 4"
        self.assertIsInstance(self.export(5, ternary), bool)
        parens = "((((((((n==1)))))))) ? 0 : 1"
        self.assertIsInstance(self.export(2, parens), bool)

    def test_invalid_rules_raise_valueerror(self):
        invalid = [
            "",                          # empty
            "n",                         # bare n
            "n==1",                      # bare condition
            "(n==1)",                    # parenthesized bare condition
            "n==1 ? 0",                  # missing ':' branch
            "n==1 ? 0 :",                # missing branch
            "n==1 ? 0 : 1 : 2",          # trailing tokens
            "(n==1 ? 0 : 1)",            # ternary is not a condition
            "n==1 ? (n==2 ? 0 : 1) : 2",  # parenthesized ternary branch
            "1==n ? 0 : 1",              # constant on the left
            "n==1 ? 0 : 2",              # index outside nplurals=2
            "n%0==1 ? 0 : 1",            # zero modulo
            "n%7==1 ? 0 : 1",            # 7 does not divide 600
            "n%601==1 ? 0 : 1",          # 601 does not divide 600
            "n==-1 ? 0 : 1",             # negative constant
            "n==1.0 ? 0 : 1",            # non-integer
            "m==1 ? 0 : 1",              # unknown identifier
            "N==1 ? 0 : 1",              # uppercase N
            "n&1 ? 0 : 1",               # bitwise operator
            "n==1 && n==2",              # condition without ternary
            "!n==1 ? 0 : 1",             # '!' requires parentheses
            "n==1 ? 0 : 1 && n==2",      # condition as a branch
            "n==1 ?",                    # truncated
            "n==1 ? 0 : n==2",           # condition as a branch
        ]
        for expression in invalid:
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    self.export(2, expression)

    def test_size_and_count_limits(self):
        def chain(comparisons, constant="1"):
            return " && ".join("n==%s" % constant for _ in range(comparisons)) \
                + " ? 0 : 1"
        # 25 comparisons exceed the limit; 24 are accepted (204 bytes).
        with self.assertRaises(ValueError):
            self.export(2, chain(25))
        self.assertIsInstance(self.export(2, chain(24)), bool)
        # 24 comparisons with wide constants exceed 384 bytes.
        self.assertGreater(len(chain(24, "1000000000")), 384)
        with self.assertRaises(ValueError):
            self.export(2, chain(24, "1000000000"))
        # Conditional nesting: 4 levels accepted, 5 rejected.
        four = "n==1 ? 0 : n==2 ? 1 : n==3 ? 2 : n==4 ? 3 : 4"
        self.assertIsInstance(self.export(5, four), bool)
        five = "n==1 ? 0 : n==2 ? 1 : n==3 ? 2 : n==4 ? 3 : n==5 ? 4 : 5"
        with self.assertRaises(ValueError):
            self.export(6, five)
        # Parenthesis nesting: 8 levels accepted, 9 rejected.
        self.assertIsInstance(
            self.export(2, "((((((((n==1)))))))) ? 0 : 1"), bool)
        with self.assertRaises(ValueError):
            self.export(2, "(((((((((n==1))))))))) ? 0 : 1")

    def test_nplurals_range(self):
        for bad in (0, 9, -1, True, "2", 2.0, None):
            with self.subTest(nplurals=bad):
                with self.assertRaises(ValueError):
                    self.export(bad, "0")
        with self.assertRaises(ValueError):
            self.export(2, "n==1 ? 0 : 2")   # index 2 outside nplurals=2

    def test_expression_type_and_dest(self):
        with self.assertRaises(ValueError):
            self.export(2, "n==1 ? 0 : é")
        with self.assertRaises(ValueError):
            self.export(2, 42)
        with self.assertRaises(ValueError):
            self.export(2, None)
        # bytes are accepted when ASCII
        self.assertIsInstance(self.export(2, b"n==1 ? 0 : 1"), bool)
        with self.assertRaises(ValueError):
            self.catalog.export_device(
                b"ctx", [(b"a", b"as")], 2, "0", io.BytesIO())


class PluralLookupTests(unittest.TestCase):
    def open_catalog(self, primary_rows, fallback_rows, order="<",
                     primary_meta=META, fallback_meta=META, chunk=997):
        primary = plural_mo(primary_rows, order, primary_meta)
        fallback = plural_mo(fallback_rows, order, fallback_meta)
        return PluralCatalog(ShortReadStream(primary, chunk),
                             ShortReadStream(fallback, chunk))

    def test_lookup_both_byte_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                catalog = self.open_catalog(
                    {b"ctx\x04a\x00as": b"one\x00many"},
                    {b"ctx\x04a\x00as": b"fone\x00fmany\x00fspecial"},
                    order=order)
                self.assertEqual(catalog.lookup(b"a", b"as", 1, b"ctx"), b"one")
                self.assertEqual(catalog.lookup(b"a", b"as", 2, b"ctx"), b"many")
                self.assertEqual(
                    catalog.lookup(b"a", b"as", 900000001, b"ctx"), b"fspecial")

    def test_lookup_without_context(self):
        catalog = self.open_catalog(
            {b"a\x00as": b"one\x00many"}, {}, chunk=4096)
        self.assertEqual(catalog.lookup(b"a", b"as", 1), b"one")
        self.assertEqual(catalog.lookup(b"a", b"as", 2), b"many")
        self.assertIsNone(catalog.lookup(b"a", b"as", 900000001))

    def test_explicit_empty_form_is_empty_not_missing(self):
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00"}, {}, chunk=4096)
        self.assertEqual(catalog.lookup(b"a", b"as", 2, b"ctx"), b"")
        self.assertIsNone(catalog.lookup(b"a", b"as", 900000001, b"ctx"))

    def test_fallback_paths(self):
        # selected form missing in primary -> fallback row
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00two"},
            {b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        self.assertEqual(catalog.lookup(b"a", b"as", 900000001, b"ctx"), b"f3")
        # too many forms in primary row -> fallback row
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"1\x002\x003\x004"},
            {b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        self.assertEqual(catalog.lookup(b"a", b"as", 1, b"ctx"), b"f1")
        # bad UTF-8 only in the selected form -> fallback; sibling form fine
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00bad-\xff"},
            {b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        self.assertEqual(catalog.lookup(b"a", b"as", 1, b"ctx"), b"one")
        self.assertEqual(catalog.lookup(b"a", b"as", 2, b"ctx"), b"f2")
        # both sides miss -> None
        self.assertIsNone(catalog.lookup(b"zz", b"zzs", 1, b"ctx"))

    def test_unusable_primary_never_blocks_fallback(self):
        good = plural_mo({b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        for bad in (b"", b"\xde\x12\x04\x95" + b"\x00" * 24,
                    plural_mo({b"ctx\x04a\x00as": b"x"}, meta=b"garbage"),
                    plural_mo({b"ctx\x04a\x00as": b"x"},
                              meta=b"Content-Type: text/plain; charset=UTF-8\n")):
            catalog = PluralCatalog(io.BytesIO(bad),
                                    ShortReadStream(good, 131))
            self.assertEqual(catalog.lookup(b"a", b"as", 2, b"ctx"), b"f2")
        # both sides unusable -> None
        catalog = PluralCatalog(io.BytesIO(b""), io.BytesIO(b""))
        self.assertIsNone(catalog.lookup(b"a", b"as", 2, b"ctx"))

    def test_corrupt_row_does_not_block_healthy_rows(self):
        primary = bytearray(plural_mo({
            b"ctx\x04a\x00as": b"one\x00two\x00three",
            b"ctx\x04b\x00bs": b"bone\x00btwo\x00bthree",
        }))
        catalog = Catalog(io.BytesIO(primary))
        self.assertEqual(catalog.count, 3)
        # Corrupt the value descriptor of the b-row (entry 2): point its
        # offset past the end of the file.
        row = 2
        struct.pack_into("<2I", primary, catalog.values + 8 * row,
                         10, len(primary) + 100)
        fallback = plural_mo({b"ctx\x04b\x00bs": b"fb1\x00fb2\x00fb3"})
        plural = PluralCatalog(ShortReadStream(bytes(primary), 4096),
                               ShortReadStream(fallback, 4096))
        # The corrupt row defers to the fallback; the healthy row still
        # answers from the primary.
        self.assertEqual(plural.lookup(b"b", b"bs", 2, b"ctx"), b"fb2")
        self.assertEqual(plural.lookup(b"a", b"as", 2, b"ctx"), b"two")

    def test_argument_validation(self):
        meta_one = b"Content-Type: text/plain; charset=UTF-8\n" \
            b"Plural-Forms: nplurals=1; plural=0;\n"
        catalog = self.open_catalog({b"a\x00as": b"1"}, {},
                                    primary_meta=meta_one,
                                    fallback_meta=meta_one, chunk=4096)
        for bad_n in (-1, 1000000001, True, 1.5, "1", None):
            with self.subTest(n=bad_n):
                with self.assertRaises(ValueError):
                    catalog.lookup(b"a", b"as", bad_n)
        with self.assertRaises(ValueError):
            catalog.lookup(b"", b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"a", b"", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"a\x00b", b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"a\x04b", b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"a" * 256, b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"\xff", b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup("a", b"as", 1)
        with self.assertRaises(ValueError):
            catalog.lookup(b"a", b"as", 1, b"")
        with self.assertRaises(ValueError):
            catalog.lookup(b"a", b"as", 1, b"c\x04d")
        # n at both boundaries is legal
        self.assertEqual(catalog.lookup(b"a", b"as", 0), b"1")
        self.assertEqual(catalog.lookup(b"a", b"as", 1000000000), b"1")

    def test_plain_catalog_still_cannot_see_plural_rows(self):
        mo = plural_mo({b"ctx\x04a\x00as": b"one\x00two\x00three"})
        catalog = Catalog(io.BytesIO(mo))
        self.assertIsNone(catalog.lookup(b"a", b"ctx"))
        self.assertIsNone(catalog.lookup(b"a"))

    def test_extreme_short_reads(self):
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00many"},
            {b"ctx\x04a\x00as": b"fone\x00fmany\x00fspecial"}, chunk=1)
        self.assertEqual(catalog.lookup(b"a", b"as", 2, b"ctx"), b"many")
        self.assertEqual(
            catalog.lookup(b"a", b"as", 900000001, b"ctx"), b"fspecial")

    def test_stream_oserror_defers_to_fallback(self):
        primary = plural_mo({b"ctx\x04a\x00as": b"one\x00two",
                             b"ctx\x04b\x00bs": b"b1\x00b2"})
        reader = Catalog(io.BytesIO(primary))
        for row in range(reader.count):
            if reader.entry(reader.keys, row) == b"ctx\x04a\x00as":
                vlen, voff = struct.unpack(
                    "<2I", reader.read(reader.values + 8 * row, 8))
                forbidden = (voff, voff + vlen + 1)
                break
        fallback = plural_mo({b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        catalog = PluralCatalog(
            FaultyStream(primary, forbidden), io.BytesIO(fallback))
        # The fault hits only the a-row's value: it defers to the fallback
        # while the healthy b-row keeps serving from the primary.
        self.assertEqual(catalog.lookup(b"a", b"as", 1, b"ctx"), b"f1")
        self.assertEqual(catalog.lookup(b"b", b"bs", 1, b"ctx"), b"b1")

    def test_truncated_row_defers_to_fallback(self):
        # The z-row's value is the last byte range of the file, so cutting
        # there leaves every earlier row healthy.
        primary = plural_mo({b"ctx\x04a\x00as": b"a1\x00a2",
                             b"ctx\x04z\x00zs": b"one\x00two"})
        reader = Catalog(io.BytesIO(primary))
        for row in range(reader.count):
            if reader.entry(reader.keys, row) == b"ctx\x04z\x00zs":
                _vlen, voff = struct.unpack(
                    "<2I", reader.read(reader.values + 8 * row, 8))
                break
        # Truncate inside the z-row's value: the row can no longer be read
        # in full, so it defers while the earlier a-row stays healthy.
        truncated = primary[:voff + 2]
        fallback = plural_mo({b"ctx\x04z\x00zs": b"f1\x00f2\x00f3"})
        catalog = PluralCatalog(io.BytesIO(truncated), io.BytesIO(fallback))
        self.assertEqual(catalog.lookup(b"z", b"zs", 1, b"ctx"), b"f1")
        self.assertEqual(catalog.lookup(b"a", b"as", 1, b"ctx"), b"a1")


class FaultyStream:
    """Seekable stream raising OSError inside one forbidden byte range."""

    def __init__(self, data, forbidden):
        self._data = data
        self._pos = 0
        self._lo, self._hi = forbidden

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = len(self._data) + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self._data) - self._pos
        end = self._pos + n
        if self._pos < self._hi and end > self._lo:
            raise OSError("faulty region")
        out = self._data[self._pos:end]
        self._pos += len(out)
        return out


class PluralExportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = os.path.join(self._tmp.name, "device.mo")

    def tearDown(self):
        self._tmp.cleanup()

    def open_catalog(self, primary_rows, fallback_rows, meta=META):
        return PluralCatalog(io.BytesIO(plural_mo(primary_rows, meta=meta)),
                             io.BytesIO(plural_mo(fallback_rows, meta=meta)))

    def test_success_is_independently_readable(self):
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00two",
             b"ctx\x04b\x00bs": b"x\x00y\x00z\x00w"},  # 4 forms > 3: unusable
            {b"ctx\x04a\x00as": b"f1\x00f2\x00f3",
             b"ctx\x04b\x00bs": b"g1\x00g2\x00g3"})
        ok = catalog.export_device(
            b"ctx", [(b"a", b"as"), (b"b", b"bs")], 3, RULE, self.dest)
        self.assertTrue(ok)
        with open(self.dest, "rb") as handle:
            data = handle.read()
        oracle = gettext.GNUTranslations(io.BytesIO(data))
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 1), "one")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 2), "two")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 900000001), "f3")
        self.assertEqual(oracle.npgettext("ctx", "b", "bs", 1), "g1")
        self.assertEqual(oracle.npgettext("ctx", "b", "bs", 900000001), "g3")
        # The product holds exactly the metadata row and the two entries.
        self.assertEqual(Catalog(io.BytesIO(data)).validate(), 3)
        # Big-endian devices are not required: the product is little-endian
        # but must still pass the plain reader.
        self.assertEqual(Catalog(io.BytesIO(data)).order, "<")

    def test_unused_device_forms_and_trailing_empty(self):
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00two"},
            {b"ctx\x04a\x00as": b"f1\x00f2\x00"})  # trailing form empty
        # nplurals=4 but the rule only ever yields 0..2 -> form 3 stays empty.
        ok = catalog.export_device(
            b"ctx", [(b"a", b"as")], 4,
            "n==900000001 ? 2 : n%2==0 ? 1 : 0", self.dest)
        self.assertTrue(ok)
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle._catalog[("ctx\x04a", 0)], "one")
        self.assertEqual(oracle._catalog[("ctx\x04a", 1)], "two")
        self.assertEqual(oracle._catalog[("ctx\x04a", 2)], "")
        self.assertEqual(oracle._catalog[("ctx\x04a", 3)], "")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 900000001), "")

    def test_conflict_and_missing_preserve_destination(self):
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00two"},
            {b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        with open(self.dest, "wb") as handle:
            handle.write(b"ORIGINAL-BYTES")
        # 900000001 (fallback special f3) and 900000004 (primary two) share
        # device form 1 but carry different bytes.
        self.assertFalse(catalog.export_device(
            b"ctx", [(b"a", b"as")], 2, "n>=900000001 ? 1 : 0", self.dest))
        with open(self.dest, "rb") as handle:
            self.assertEqual(handle.read(), b"ORIGINAL-BYTES")
        # A pair with no translation for some legal count also fails.
        catalog = self.open_catalog({}, {})
        self.assertFalse(catalog.export_device(
            b"ctx", [(b"a", b"as")], 2, "n==1 ? 0 : 1", self.dest))
        with open(self.dest, "rb") as handle:
            self.assertEqual(handle.read(), b"ORIGINAL-BYTES")

    def test_export_argument_validation(self):
        catalog = self.open_catalog({b"ctx\x04a\x00as": b"1"}, {})
        with self.assertRaises(ValueError):
            catalog.export_device(None, [(b"a", b"as")], 1, "0", self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(b"ctx", [], 1, "0", self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(
                b"ctx", [(b"a", b"as")] * 17, 1, "0", self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(
                b"ctx", [(b"a", b"as"), (b"a", b"other")], 1, "0", self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(b"ctx", [(b"a",)], 1, "0", self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(b"ctx", [b"a"], 1, "0", self.dest)
        # same singular twice within one context must fail
        with self.assertRaises(ValueError):
            catalog.export_device(
                b"ctx", [(b"a", b"as"), (b"a", b"as")], 1, "0", self.dest)
        for bad_nplurals in (0, 9, -1, True, "2", 2.0, None):
            with self.subTest(nplurals=bad_nplurals):
                with self.assertRaises(ValueError):
                    catalog.export_device(
                        b"ctx", [(b"a", b"as")], bad_nplurals, "0", self.dest)
        for bad_expression in ("n==1", "n==1 ? 0 : 2", "n%7==0 ? 0 : 1",
                               "n==1 ? 0 : 1" + " || n==2" * 40,
                               "n==é ? 0 : 1", "", 42, None):
            with self.subTest(expression=bad_expression):
                with self.assertRaises(ValueError):
                    catalog.export_device(
                        b"ctx", [(b"a", b"as")], 2, bad_expression, self.dest)
        with self.assertRaises(ValueError):
            catalog.export_device(
                b"ctx", [(b"a", b"as")], 1, "0", io.BytesIO())
        # a valid call must not raise and must leave a result
        self.assertIsInstance(
            catalog.export_device(b"ctx", [(b"a", b"as")], 1, "0", self.dest),
            bool)

    def test_export_with_unavailable_sides(self):
        fallback = plural_mo({b"ctx\x04a\x00as": b"f1\x00f2\x00f3"})
        # Primary is garbage: the fallback alone can still satisfy the device.
        catalog = PluralCatalog(io.BytesIO(b"\x00" * 64),
                                io.BytesIO(fallback))
        self.assertTrue(catalog.export_device(
            b"ctx", [(b"a", b"as")], 3, RULE, self.dest))
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 900000001), "f3")
        # Both sides unusable: nothing to deliver.
        catalog = PluralCatalog(io.BytesIO(b"\x00" * 64),
                                io.BytesIO(b"\x01" * 64))
        self.assertFalse(catalog.export_device(
            b"ctx", [(b"a", b"as")], 3, RULE, self.dest))

    def test_negation_and_parenthesized_device_rules(self):
        def meta(expression, nplurals=2):
            return ("Content-Type: text/plain; charset=UTF-8\n"
                    "Plural-Forms: nplurals=%d; plural=%s;\n"
                    % (nplurals, expression)).encode()
        # Catalogs and device share one classification, so every device
        # form is constant per pair and the export must succeed.
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"one\x00many"}, {},
            meta=meta("!(n==1) ? 1 : 0"))
        self.assertTrue(catalog.export_device(
            b"ctx", [(b"a", b"as")], 2, "!(n==1) ? 1 : 0", self.dest))
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 1), "one")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 5), "many")
        catalog = self.open_catalog(
            {b"ctx\x04a\x00as": b"odd\x00even"}, {},
            meta=meta("((n%2==0) && !(n==0)) ? 1 : 0"))
        self.assertTrue(catalog.export_device(
            b"ctx", [(b"a", b"as")], 2,
            "((n%2==0) && !(n==0)) ? 1 : 0", self.dest))
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 0), "odd")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 4), "even")

    def test_boundary_count_device_rule(self):
        # A constant at the edge of the legal range: n=10**9 alone forms the
        # second device class; constant translations make it lossless.
        meta = (b"Content-Type: text/plain; charset=UTF-8\n"
                b"Plural-Forms: nplurals=1; plural=0;\n")
        catalog = self.open_catalog({b"ctx\x04a\x00as": b"only"}, {},
                                    meta=meta)
        self.assertTrue(catalog.export_device(
            b"ctx", [(b"a", b"as")], 2, "n>=1000000000 ? 1 : 0", self.dest))
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 0), "only")
        self.assertEqual(oracle.npgettext("ctx", "a", "as", 1000000000),
                         "only")

    def test_max_keys_export(self):
        pairs = [(f"k{i:02d}".encode(), b"plural") for i in range(16)]
        primary = {b"ctx\x04%s\x00plural" % s: b"v%d\x00w%d" % (i, i)
                   for i, (s, _p) in enumerate(pairs)}
        meta = (b"Content-Type: text/plain; charset=UTF-8\n"
                b"Plural-Forms: nplurals=2; plural=n==1 ? 0 : 1;\n")
        catalog = self.open_catalog(primary, {}, meta=meta)
        self.assertTrue(catalog.export_device(
            b"ctx", pairs, 2, "n==1 ? 0 : 1", self.dest))
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        for i, (s, _p) in enumerate(pairs):
            self.assertEqual(oracle.npgettext("ctx", s.decode(), "plural", 1),
                             "v%d" % i)
            self.assertEqual(oracle.npgettext("ctx", s.decode(), "plural", 7),
                             "w%d" % i)


DIVISORS_600 = [d for d in range(1, 601) if 600 % d == 0]


def random_condition(rnd):
    parts = []
    for _ in range(rnd.randint(1, 2)):
        operand = "n" if rnd.random() < 0.5 else "n%%%d" % rnd.choice(
            DIVISORS_600)
        op = rnd.choice(["==", "!=", "<", "<=", ">", ">="])
        parts.append("%s%s%d" % (operand, op, rnd.randint(0, 1500)))
    text = rnd.choice([" && ", " || "]).join(parts)
    if rnd.random() < 0.3:
        text = "(%s)" % text
    if rnd.random() < 0.2:
        text = "!(%s)" % text
    return text


def random_expression(rnd, nplurals, depth=0):
    if depth >= 2 or rnd.random() < 0.35:
        return str(rnd.randrange(nplurals))
    return "%s ? %s : %s" % (
        random_condition(rnd),
        random_expression(rnd, nplurals, depth + 1),
        random_expression(rnd, nplurals, depth + 1))


def random_row(rnd, nplurals):
    forms = []
    for _ in range(rnd.randint(1, nplurals + 1)):
        r = rnd.random()
        if r < 0.15:
            forms.append(b"")
        elif r < 0.25:
            forms.append(b"bad-\xff\xfe")
        else:
            forms.append(rnd.choice([b"alpha", b"beta", b"gamma"])
                         + b"-" + str(rnd.randrange(1000)).encode())
    return b"\x00".join(forms)


class PluralExportPropertyTests(unittest.TestCase):
    """export_device must agree with a naive per-count scan.

    Every random rule constant stays at most 1500, so scanning
    [0, 5000] visits every (comparison region, mod-600 class) combination
    the rules can produce on the whole legal range.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = os.path.join(self._tmp.name, "device.mo")

    def tearDown(self):
        self._tmp.cleanup()

    def test_export_matches_naive_scan(self):
        rnd = random.Random(20261211)
        for trial in range(24):
            with self.subTest(trial=trial):
                dest = os.path.join(self._tmp.name, "device-%d.mo" % trial)
                self.run_trial(rnd, dest)

    def run_trial(self, rnd, dest):
        singular, plural, context = b"item", b"items", b"ctx"
        sides = []
        for _name in ("primary", "fallback"):
            nplurals = rnd.randint(1, 4)
            expression = random_expression(rnd, nplurals)
            meta = ("Content-Type: text/plain; charset=UTF-8\n"
                    "Plural-Forms: nplurals=%d; plural=%s;\n"
                    % (nplurals, expression)).encode()
            rows = {}
            if rnd.random() < 0.75:
                rows[context + b"\x04" + singular + b"\x00" + plural] = \
                    random_row(rnd, nplurals)
            sides.append(plural_mo(rows, meta=meta))
        device_nplurals = rnd.randint(1, 4)
        device_expression = random_expression(rnd, device_nplurals)
        device_select, _ = catalog_module._compile_plural_rule(
            device_expression, device_nplurals)

        catalog = PluralCatalog(io.BytesIO(sides[0]), io.BytesIO(sides[1]))
        naive = {}
        complete = consistent = True
        for n in range(5001):
            value = catalog.lookup(singular, plural, n, context)
            if value is None:
                complete = False
                break
            device_index = device_select(n)
            if device_index in naive:
                if naive[device_index] != value:
                    consistent = False
                    break
            else:
                naive[device_index] = value

        ok = catalog.export_device(
            context, [(singular, plural)], device_nplurals,
            device_expression, dest)
        self.assertEqual(ok, complete and consistent)
        if not ok:
            self.assertFalse(os.path.exists(dest))
            return
        with open(dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        msgid = (context + b"\x04" + singular).decode()
        for device_index, expected in naive.items():
            self.assertEqual(
                oracle._catalog[(msgid, device_index)].encode(), expected)
        for device_index in range(device_nplurals):
            if device_index not in naive:
                self.assertEqual(oracle._catalog[(msgid, device_index)], "")


BULK_COUNT = 8196
BULK_VALUE_SIZE = 1450


def acceptance_catalogs(order="<", seed=20261211):
    """The acceptance geometry: ~8200 rows and ~12 MiB of unrelated rows."""
    rnd = random.Random(seed)
    bulk = {f"bulk{i:06d}".encode(): rnd.randbytes(BULK_VALUE_SIZE)
            for i in range(BULK_COUNT)}
    primary = plural_mo({
        **bulk,
        b"term\x04item\x00items": b"item-one\x00",
        b"term\x04file\x00files": b"file-one\x00file-bad-\xff\xfe",
    }, order)
    fallback = plural_mo({
        **bulk,
        b"term\x04item\x00items": b"item-fb-one\x00item-fb-many\x00",
        b"term\x04file\x00files":
            b"file-fb-one\x00file-fb-many\x00file-special-900000001",
    }, order)
    return primary, fallback


class PluralAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.primary, cls.fallback = acceptance_catalogs()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = os.path.join(self._tmp.name, "device.mo")

    def tearDown(self):
        self._tmp.cleanup()

    def open_counted(self, chunk=997):
        primary = ShortReadStream(self.primary, chunk)
        fallback = ShortReadStream(self.fallback, chunk)
        catalog = PluralCatalog(primary, fallback)
        return catalog, primary, fallback

    def test_fixture_geometry(self):
        self.assertEqual(Catalog(io.BytesIO(self.primary)).count,
                         BULK_COUNT + 3)
        self.assertGreater(len(self.primary), 11 * 1024 * 1024)
        self.assertGreater(len(self.fallback), 11 * 1024 * 1024)

    def test_acceptance_lookups_within_read_budget(self):
        expectations = [
            ((b"item", b"items", 1, b"term"), b"item-one"),
            ((b"item", b"items", 2, b"term"), b""),       # explicit empty
            ((b"file", b"files", 2, b"term"), b"file-fb-many"),  # bad UTF-8
            ((b"file", b"files", 900000001, b"term"),
             b"file-special-900000001"),                  # fallback special
            ((b"item", b"items", 900000001, b"term"), b""),
        ]
        for args, expected in expectations:
            with self.subTest(args=args):
                catalog, primary, fallback = self.open_counted()
                self.assertEqual(catalog.lookup(*args), expected)
                self.assertLessEqual(primary.returned + fallback.returned,
                                     READ_BUDGET)

    def test_acceptance_export_reject_then_accept(self):
        keys = [(b"item", b"items"), (b"file", b"files")]
        with open(self.dest, "wb") as handle:
            handle.write(b"ORIGINAL-BYTES")
        catalog, primary, fallback = self.open_counted()
        # Groups 900000001 and 900000004 into one device form: conflict.
        self.assertFalse(catalog.export_device(
            b"term", keys, 2, "n>=900000001 ? 1 : 0", self.dest))
        self.assertLessEqual(primary.returned + fallback.returned,
                             READ_BUDGET)
        with open(self.dest, "rb") as handle:
            self.assertEqual(handle.read(), b"ORIGINAL-BYTES")

        catalog, primary, fallback = self.open_counted()
        self.assertTrue(catalog.export_device(b"term", keys, 3, RULE,
                                              self.dest))
        self.assertLessEqual(primary.returned + fallback.returned,
                             READ_BUDGET)
        with open(self.dest, "rb") as handle:
            data = handle.read()
        oracle = gettext.GNUTranslations(io.BytesIO(data))
        self.assertEqual(oracle.npgettext("term", "item", "items", 1),
                         "item-one")
        self.assertEqual(oracle.npgettext("term", "item", "items", 2), "")
        self.assertEqual(
            oracle.npgettext("term", "item", "items", 900000001), "")
        self.assertEqual(oracle.npgettext("term", "file", "files", 1),
                         "file-one")
        self.assertEqual(oracle.npgettext("term", "file", "files", 2),
                         "file-fb-many")
        self.assertEqual(oracle.npgettext("term", "file", "files", 900000001),
                         "file-special-900000001")
        self.assertEqual(oracle.npgettext("term", "file", "files", 900000004),
                         "file-fb-many")
        self.assertEqual(Catalog(io.BytesIO(data)).validate(), 3)

    def test_acceptance_export_deadline_in_subprocess(self):
        script = os.path.join(self._tmp.name, "timed_export.py")
        with open(script, "w") as handle:
            handle.write(TIMED_EXPORT_SCRIPT)
        primary_path = os.path.join(self._tmp.name, "primary.mo")
        fallback_path = os.path.join(self._tmp.name, "fallback.mo")
        with open(primary_path, "wb") as handle:
            handle.write(self.primary)
        with open(fallback_path, "wb") as handle:
            handle.write(self.fallback)
        result = subprocess.run(
            [sys.executable, "-I", script, PROJECT_DIR, primary_path,
             fallback_path, self.dest],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        elapsed = float(result.stdout.strip())
        self.assertLess(elapsed, EXPORT_DEADLINE)
        with open(self.dest, "rb") as handle:
            oracle = gettext.GNUTranslations(handle)
        self.assertEqual(oracle.npgettext("term", "file", "files", 900000001),
                         "file-special-900000001")


TIMED_EXPORT_SCRIPT = r"""
import io
import os
import sys
import time

sys.path.insert(0, sys.argv[1])
from catalog import PluralCatalog  # noqa: E402

start = time.monotonic()
with open(sys.argv[2], "rb") as primary, open(sys.argv[3], "rb") as fallback:
    catalog = PluralCatalog(primary, fallback)
    ok = catalog.export_device(
        b"term", [(b"item", b"items"), (b"file", b"files")], 3,
        "n==900000001 ? 2 : n%2==0 ? 1 : 0", sys.argv[4])
elapsed = time.monotonic() - start
if not ok:
    raise SystemExit("export failed")
print("%.3f" % elapsed)
"""


if __name__ == "__main__":
    unittest.main()
