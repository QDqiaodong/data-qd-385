import gettext
import io
import struct
import unittest

from catalog import Catalog, InvalidCatalog
from sample import fixture


class ReadCounter(io.BytesIO):
    read_calls = 0

    def read(self, length):
        self.read_calls += 1
        return super().read(length)


class CatalogTests(unittest.TestCase):
    def test_both_byte_orders_match_gettext(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                data = fixture(order)
                catalog = Catalog(io.BytesIO(data))
                self.assertEqual(catalog.validate(), 4)
                oracle = gettext.GNUTranslations(io.BytesIO(data))
                self.assertEqual(catalog.lookup(b"Archive").decode(), oracle.gettext("Archive"))
                self.assertEqual(catalog.lookup(b"Archive", b"menu").decode(), oracle.pgettext("menu", "Archive"))
                self.assertEqual(catalog.lookup(b"paused"), b"")
                self.assertIsNone(catalog.lookup(b"Archive", b"dialog"))

    def test_lookup_reads_logarithmically(self):
        source = ReadCounter(fixture(messages={f"key{i:04d}".encode(): b"value" for i in range(1024)}))
        catalog = Catalog(source)
        source.read_calls = 0
        self.assertEqual(catalog.lookup(b"key0000"), b"value")
        self.assertLessEqual(source.read_calls, 24)

    def test_truncated_and_overlapping_ranges(self):
        sample = bytearray(fixture())
        with self.assertRaises(InvalidCatalog):
            Catalog(io.BytesIO(sample[:-1])).validate()
        struct.pack_into("<I", sample, 16, 28)
        with self.assertRaisesRegex(InvalidCatalog, "overlapping"):
            Catalog(io.BytesIO(sample))

    def test_unsorted_keys_detected_by_validation(self):
        sample = bytearray(fixture())
        first, second = sample[28:36], sample[36:44]
        sample[28:36], sample[36:44] = second, first
        with self.assertRaisesRegex(InvalidCatalog, "sorted"):
            Catalog(io.BytesIO(sample)).validate()
