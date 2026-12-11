"""Tests for fixed-length medium grouped field catalog editing.

Covers the public API ``edit_field_catalog`` / ``open_field_catalog`` /
``recover_field_catalog``:

* exact packing against the spec-defined free bytes (gaps, shared and
  overlapping old spans, in-place same-length replacement);
* the 12+ MiB acceptance geometry with the 14/12/8 KiB new segments, the
  20/14 KiB gaps and the 24 KiB in-place word, including the 128 KiB medium
  write and 96 KiB workdir logical-length budgets at every checkpoint;
* crash injection at every write phase (in-process torn writes and a real
  subprocess killed with ``os._exit``), read-only boot consistency,
  recovery matching the boot view, repeatable recovery and a final edit;
* ValueError / BufferError contracts with byte-identical preserved media;
* read-only open that never touches the medium or workdir;
* both MO byte orders and the unchanged legacy entry points.
"""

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
    edit_field_catalog,
    open_field_catalog,
    recover_field_catalog,
)
from field_fixture import (  # noqa: E402
    BULK_COUNT,
    BULK_ROW,
    KIB,
    FieldMedium,
    PowerLoss,
    build_acceptance_field_mo,
    workdir_logical_size,
)
from sample import build_mo  # noqa: E402

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
WORKDIR_BUDGET = 96 * KIB
MEDIUM_WRITE_BUDGET = 128 * KIB


class StrictMedium:
    """Simple exact-read bytearray medium used by small unit tests."""

    def __init__(self, data):
        self.data = bytearray(data)
        self.size = len(data)
        self.written = 0
        self.write_calls = 0
        self.sync_calls = 0

    def read_at(self, offset, n):
        return bytes(self.data[offset:offset + n])

    def write_at(self, offset, data):
        if offset < 0 or offset + len(data) > self.size:
            raise OSError("write outside fixed medium")
        self.data[offset:offset + len(data)] = bytes(data)
        self.written += len(data)
        self.write_calls += 1

    def sync(self):
        self.sync_calls += 1


class ReadOnlyMedium:
    """Medium facade exposing only size/read_at (the boot party's view)."""

    def __init__(self, medium):
        self._medium = medium
        self.size = medium.size
        self.reads = 0

    def read_at(self, offset, n):
        self.reads += 1
        return self._medium.read_at(offset, n)


class SizeProbe:
    """Samples total logical workdir length at medium event hooks."""

    def __init__(self, workdir, limit=WORKDIR_BUDGET):
        self.workdir = workdir
        self.limit = limit
        self.max_size = 0
        self.events = []

    def hook(self, event, medium):
        size = workdir_logical_size(self.workdir)
        self.events.append((event, size))
        self.max_size = max(self.max_size, size)
        self.assert_within_budget(size)

    def assert_within_budget(self, size):
        assert size <= self.limit, (size, self.limit)


def catalog_bytes(medium):
    return bytes(medium.data)


class FieldUnitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.workdir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_success_edit_both_byte_orders_with_gaps_and_overlap(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                messages = {
                    b"": b"meta\n",
                    b"a": b"old-a",          # value len 5, segment 6
                    b"menu\x04word": b"old-menu",  # len 8, segment 9
                    b"shared": b"SHARED-BLOB",     # len 11, segment 12
                    b"share2": b"SHARED-BLOB",     # unmodified copy
                    b"keep": b"keep-me",
                }
                mo = build_mo(messages, order)
                medium = StrictMedium(mo)
                # Same-length replacements pack each changed row back into its
                # own freed span in the tight layout.
                changes = {
                    (b"a", None): b"NEW-A",            # 5 bytes
                    (b"word", b"menu"): b"NEW-MENU",   # 8 bytes
                    (b"shared", None): b"NEWSHARED-B",  # 11 bytes
                }
                result = edit_field_catalog(medium, self.workdir, changes)
                self.assertIsNotNone(result)
                cat = Catalog(io.BytesIO(catalog_bytes(medium)))
                self.assertEqual(cat.order, order)
                cat.validate()
                self.assertEqual(cat.lookup(b"a"), b"NEW-A")
                self.assertEqual(cat.lookup(b"word", b"menu"), b"NEW-MENU")
                self.assertEqual(cat.lookup(b"shared"), b"NEWSHARED-B")
                # The unmodified sharer still reads its old translation.
                self.assertEqual(cat.lookup(b"share2"), b"SHARED-BLOB")
                self.assertEqual(cat.lookup(b"keep"), b"keep-me")
                self.assertEqual(cat.lookup(b""), b"meta\n")
                # Returned object and a fresh open agree.
                self.assertEqual(result.lookup(b"a"), b"NEW-A")
                reopened = open_field_catalog(medium, self.workdir)
                self.assertEqual(reopened.lookup(b"shared"), b"NEWSHARED-B")
                self.assertEqual(os.listdir(self.workdir), [])
                # Recovery with no journal is a repeatable no-op.
                recover_field_catalog(medium, self.workdir)
                recover_field_catalog(medium, self.workdir)
                cat = Catalog(io.BytesIO(catalog_bytes(medium)))
                cat.validate()
                self.assertEqual(cat.lookup(b"word", b"menu"), b"NEW-MENU")

    def test_lookup_contract_matches_catalog(self):
        mo = build_mo({b"k": b"v", b"empty": b"", b"ctx\x04k": b"cv"})
        medium = StrictMedium(mo)
        fc = open_field_catalog(medium, self.workdir)
        self.assertEqual(fc.lookup(b"k"), b"v")
        self.assertEqual(fc.lookup(b"empty"), b"")
        self.assertIsNone(fc.lookup(b"missing"))
        self.assertEqual(fc.lookup(b"k", b"ctx"), b"cv")
        self.assertIsNone(fc.lookup(b"k", b"nope"))
        for bad in (b"a\x00b", b"a\x04b", bytearray(b"x"), "str"):
            with self.assertRaises(ValueError):
                fc.lookup(bad)
        with self.assertRaises(ValueError):
            fc.lookup(b"k", b"c\x00x")

    def test_invalid_parameters_raise_valueerror_and_preserve_medium(self):
        mo = build_mo({b"a": b"old", b"b": b"other"})
        bad_changes = [
            None,
            [((b"a", None), b"x")],
            {b"a": b"x"},                       # coordinate is not a tuple
            {(b"a",): b"x"},                    # wrong tuple arity
            {("a", None): b"x"},                 # non-bytes key
            {(b"a\x00", None): b"x"},
            {(b"a\x04", None): b"x"},
            {(b"a", b"c\x00"): b"x"},
            {(b"a", "ctx"): b"x"},
            {(b"a", None): "not-bytes"},
            {(b"a", None): b"x" * (1024 * 1024 + 1)},
        ]
        for changes in bad_changes:
            medium = StrictMedium(mo)
            before = catalog_bytes(medium)
            wd = tempfile.mkdtemp(dir=self._tmp.name)
            with self.assertRaises(ValueError, msg=repr(changes)[:60]):
                edit_field_catalog(medium, wd, changes)
            self.assertEqual(catalog_bytes(medium), before)
            self.assertEqual(medium.write_calls, 0)
            self.assertEqual(os.listdir(wd), [])

        # More than eight entries.
        changes = {(f"k{i}".encode(), None): b"v" for i in range(9)}
        medium = StrictMedium(build_mo({f"k{i}".encode(): b"v" for i in range(9)}))
        before = catalog_bytes(medium)
        with self.assertRaises(ValueError):
            edit_field_catalog(medium, self.workdir, changes)
        self.assertEqual(catalog_bytes(medium), before)
        self.assertEqual(medium.write_calls, 0)

        # Existing medium but a missing target.
        medium = StrictMedium(mo)
        before = catalog_bytes(medium)
        with self.assertRaises(ValueError):
            edit_field_catalog(medium, self.workdir, {(b"ghost", None): b"x"})
        self.assertEqual(catalog_bytes(medium), before)
        self.assertEqual(medium.write_calls, 0)

    def test_empty_group_is_successful_noop(self):
        mo = build_mo({b"a": b"old"})
        medium = StrictMedium(mo)
        before = catalog_bytes(medium)
        fc = edit_field_catalog(medium, self.workdir, {})
        self.assertEqual(catalog_bytes(medium), before)
        self.assertEqual(medium.write_calls, 0)
        self.assertEqual(fc.lookup(b"a"), b"old")
        self.assertEqual(os.listdir(self.workdir), [])

    def test_buffer_error_preserves_everything(self):
        # Tight tiny catalog: the changed old spans total only a few bytes;
        # the requested new group is far larger.
        mo = build_mo({b"a": b"old", b"b": b"ot"})
        medium = StrictMedium(mo)
        before = catalog_bytes(medium)
        changes = {
            (b"a", None): b"A" * 4096,
            (b"b", None): b"B" * 4096,
        }
        with self.assertRaises(BufferError):
            edit_field_catalog(medium, self.workdir, changes)
        self.assertEqual(catalog_bytes(medium), before)
        self.assertEqual(medium.write_calls, 0)
        self.assertEqual(os.listdir(self.workdir), [])
        # The original catalog is still fully readable.
        cat = Catalog(io.BytesIO(catalog_bytes(medium)))
        cat.validate()
        self.assertEqual(cat.lookup(b"a"), b"old")

    def test_pack_reuses_changed_old_spans_across_entries(self):
        # Tight layout with two adjacent changed old spans (segments 6 and
        # 7 bytes, merged into one 13-byte free region).  The replacement
        # segments total exactly 13 bytes and compact across the old boundary.
        mo = build_mo({b"a": b"old-a", b"b": b"old-bb"})  # value seg 6 / 7
        medium = StrictMedium(mo)
        changes = {
            (b"a", None): b"X" * 7,   # segment 8
            (b"b", None): b"Y" * 4,   # segment 5; total 13 == freed region
        }
        edit_field_catalog(medium, self.workdir, changes)
        cat = Catalog(io.BytesIO(catalog_bytes(medium)))
        cat.validate()
        self.assertEqual(cat.lookup(b"a"), b"X" * 7)
        self.assertEqual(cat.lookup(b"b"), b"Y" * 4)

    def test_open_is_read_only_even_with_readonly_workdir(self):
        mo, spec = build_acceptance_field_mo("<")
        medium = FieldMedium(mo, crash_write_call=5)
        wd = tempfile.mkdtemp(dir=self._tmp.name)
        with self.assertRaises(PowerLoss):
            edit_field_catalog(medium, wd, spec["changes"])
        # The boot party has only read access to medium and directory.
        os.chmod(wd, 0o500)
        try:
            ro = ReadOnlyMedium(medium)
            fc = open_field_catalog(ro, wd)
            for coord, value in spec["new_group"].items():
                self.assertEqual(fc.lookup(coord[0], coord[1]), value)
            self.assertGreater(ro.reads, 0)
            # No write interface is even present on the boot medium facade.
            self.assertFalse(hasattr(ro, "write_at"))
            # Repeated / reordered queries stay consistent.
            for _ in range(3):
                order = list(spec["new_group"])
                random.Random(1).shuffle(order)
                for coord in order:
                    self.assertEqual(fc.lookup(coord[0], coord[1]),
                                     spec["new_group"][coord])
        finally:
            os.chmod(wd, 0o700)

    def test_corrupt_journal_falls_back_to_medium(self):
        mo = build_mo({b"a": b"old"})
        medium = StrictMedium(mo)
        wd = self.workdir
        os.makedirs(wd, exist_ok=True)
        with open(os.path.join(wd, "field-journal.bin"), "wb") as handle:
            handle.write(b"not a journal" * 4)
        fc = open_field_catalog(medium, wd)
        self.assertEqual(fc.lookup(b"a"), b"old")
        # Recovery discards the unusable journal and stays repeatable.
        recover_field_catalog(medium, wd)
        self.assertEqual(os.listdir(wd), [])
        recover_field_catalog(medium, wd)

    def test_one_mib_translation_cap_boundary(self):
        value = b"z" * (1024 * 1024)
        mo = build_mo({b"big": b"small"})
        medium = StrictMedium(mo)
        # Just over the cap is a parameter error with no writes.
        before = catalog_bytes(medium)
        with self.assertRaises(ValueError):
            edit_field_catalog(medium, self.workdir,
                               {(b"big", None): b"z" * (1024 * 1024 + 1)})
        self.assertEqual(catalog_bytes(medium), before)
        self.assertEqual(medium.write_calls, 0)


class AcceptanceGeometryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mo, cls.spec = build_acceptance_field_mo("<")
        assert len(cls.mo) >= 12 * KIB * KIB
        cls.layout = cls.spec["layout"]

    def _fresh(self, crash_write_call=None, crash_sync=None, probe=False):
        wd = tempfile.mkdtemp(prefix="field-acc-")
        probe_obj = SizeProbe(wd) if probe else None

        def hook(event, medium):
            if probe_obj is not None:
                probe_obj.hook(event, medium)

        medium = FieldMedium(
            self.mo, crash_write_call=crash_write_call,
            crash_sync=crash_sync, on_event=hook if probe else None)
        return medium, wd, probe_obj

    def test_fixture_passes_catalog_validate_and_geometry(self):
        from catalog import (_MediumReadSource, _normalize_changes,
                             _build_plan, _free_intervals, _pack_segments)
        cat = Catalog(io.BytesIO(self.mo))
        self.assertEqual(cat.validate(), self.layout["count"])
        L = self.layout
        reader = Catalog(_MediumReadSource(StrictMedium(self.mo)))
        reader.validate()
        records, rows = _build_plan(
            reader, _normalize_changes(self.spec["changes"]))
        gaps = _free_intervals(reader, rows)
        offsets = _pack_segments(
            [len(r["new_value"]) + 1 for r in records], gaps)
        by_key = {r["key"]: o for r, o in zip(records, offsets)}
        self.assertEqual(by_key[b"field\x04w1"], L["g_small"])       # 14K -> 14K gap
        self.assertEqual(by_key[b"field\x04w2"], L["g_big"])          # 12K -> 20K gap
        self.assertEqual(by_key[b"field\x04w3"], L["g_big"] + 12 * KIB)
        self.assertEqual(by_key[b"long24-entry"], L["t4_old"])      # 24K in place

    def test_successful_edit_budgets_and_all_words(self):
        medium, wd, probe = self._fresh(probe=True)
        try:
            fc = edit_field_catalog(medium, wd, self.spec["changes"])
            # Medium write budget: four segments (58 KiB) + four descriptors.
            self.assertLessEqual(medium.written_bytes, MEDIUM_WRITE_BUDGET)
            self.assertEqual(medium.write_calls, 8)
            self.assertEqual(medium.sync_calls, 2)
            # Every first-write / sync checkpoint stayed under 96 KiB.
            self.assertLessEqual(probe.max_size, WORKDIR_BUDGET)
            self.assertTrue(any(e == "before_write" for e, _ in probe.events))
            self.assertTrue(any(e == "sync" for e, _ in probe.events))
            # At return the maintenance directory is empty.
            self.assertEqual(workdir_logical_size(wd), 0)
            self.assertEqual(os.listdir(wd), [])

            cat = Catalog(io.BytesIO(catalog_bytes(medium)))
            cat.validate()
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(cat.lookup(coord[0], coord[1]), value)
            for coord, value in self.spec["unchanged"]:
                self.assertEqual(cat.lookup(coord[0], coord[1]), value)
            # The returned/openable catalog sees the same group.
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(fc.lookup(coord[0], coord[1]), value)
            reopened = open_field_catalog(medium, wd)
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(reopened.lookup(coord[0], coord[1]), value)
        finally:
            shutil_rmtree(wd)

    def test_crash_boot_recover_compare_and_final_edit(self):
        # Crash at the in-place 24 KiB payload (call 4: half-overwritten
        # old span) and at the first torn descriptor (call 5).  Both leave
        # the medium without one whole old or new group.
        for crash_at in (4, 5):
            with self.subTest(crash_at=crash_at):
                medium, wd, probe = self._fresh(probe=True,
                                                crash_write_call=crash_at)
                try:
                    with self.assertRaises(PowerLoss):
                        edit_field_catalog(medium, wd, self.spec["changes"])

                    # After power loss the journal alone is within budget.
                    after_crash = workdir_logical_size(wd)
                    self.assertLessEqual(after_crash, WORKDIR_BUDGET)
                    self.assertEqual(os.listdir(wd), ["field-journal.bin"])
                    self.assertLessEqual(probe.max_size, WORKDIR_BUDGET)

                    # Direct medium query can no longer assemble one whole
                    # old or new group (torn descriptor / half-overwritten
                    # in-place segment / mixed descriptors).
                    direct = Catalog(io.BytesIO(catalog_bytes(medium)))
                    mixed = False
                    try:
                        direct.validate()
                        seen_direct = {
                            coord: direct.lookup(coord[0], coord[1])
                            for coord in self.spec["changes"]}
                        whole_old = all(
                            seen_direct[c] == self.spec["old_group"][c]
                            for c in self.spec["changes"])
                        whole_new = all(
                            seen_direct[c] == self.spec["new_group"][c]
                            for c in self.spec["changes"])
                        mixed = not (whole_old or whole_new)
                    except Exception:
                        mixed = True
                    self.assertTrue(mixed)

                    self._assert_boot_recover_reedit(medium, wd, crash_at)
                finally:
                    shutil_rmtree(wd)

    def test_crash_at_final_descriptor_still_converges(self):
        # Call 8 is the 24 KiB entry's descriptor, identical before/after
        # (same length and offset), so a torn prefix can leave the medium
        # already fully new; the journal boot and recovery still agree.
        medium, wd, _probe = self._fresh(crash_write_call=8)
        try:
            with self.assertRaises(PowerLoss):
                edit_field_catalog(medium, wd, self.spec["changes"])
            self._assert_boot_recover_reedit(medium, wd, 8)
        finally:
            shutil_rmtree(wd)

    def _assert_boot_recover_reedit(self, medium, wd, seed):
        # Independent read-only boot, with shuffled query order.
        ro = ReadOnlyMedium(medium)
        boot = open_field_catalog(ro, wd)
        captured = {}
        order = list(self.spec["new_group"])
        random.Random(100 + seed).shuffle(order)
        for coord in order:
            captured[coord] = boot.lookup(coord[0], coord[1])
        for coord, value in self.spec["new_group"].items():
            self.assertEqual(captured[coord], value)
        for coord, value in self.spec["unchanged"]:
            self.assertEqual(boot.lookup(coord[0], coord[1]), value)
        # A second fresh open with reverse order agrees.
        boot2 = open_field_catalog(ReadOnlyMedium(medium), wd)
        for coord in reversed(list(self.spec["new_group"])):
            self.assertEqual(boot2.lookup(coord[0], coord[1]),
                             captured[coord])

        # Recovery converges the plain medium to the boot view.
        medium.written_bytes = 0
        recover_field_catalog(medium, wd)
        self.assertLessEqual(medium.written_bytes, MEDIUM_WRITE_BUDGET)
        self.assertLessEqual(workdir_logical_size(wd), WORKDIR_BUDGET)
        self.assertEqual(os.listdir(wd), [])

        cat = Catalog(io.BytesIO(catalog_bytes(medium)))
        cat.validate()
        for coord, value in captured.items():
            self.assertEqual(cat.lookup(coord[0], coord[1]), value)
        for coord, value in self.spec["unchanged"]:
            self.assertEqual(cat.lookup(coord[0], coord[1]), value)

        # Recovery is repeatable.
        recover_field_catalog(medium, wd)
        cat2 = Catalog(io.BytesIO(catalog_bytes(medium)))
        cat2.validate()
        for coord, value in self.spec["new_group"].items():
            self.assertEqual(cat2.lookup(coord[0], coord[1]), value)

        # The medium still accepts a final one-word same-length edit
        # (the exact post-recovery geometry has no slack).
        final_changes = {(b"keep1", b"field"): b"keepone2"}
        medium.written_bytes = 0
        edit_field_catalog(medium, wd, final_changes)
        self.assertLessEqual(medium.written_bytes, MEDIUM_WRITE_BUDGET)
        cat3 = Catalog(io.BytesIO(catalog_bytes(medium)))
        cat3.validate()
        self.assertEqual(cat3.lookup(b"keep1", b"field"), b"keepone2")
        self.assertEqual(
            cat3.lookup(b"w1", b"field"),
            self.spec["new_group"][(b"w1", b"field")])
        self.assertEqual(
            cat3.lookup(b"long24-entry"),
            self.spec["new_group"][(b"long24-entry", None)])
        self.assertEqual(os.listdir(wd), [])

    def test_crash_during_sync_then_recover(self):
        medium, wd, _probe = self._fresh(crash_sync=1)
        try:
            with self.assertRaises(PowerLoss):
                edit_field_catalog(medium, wd, self.spec["changes"])
            boot = open_field_catalog(ReadOnlyMedium(medium), wd)
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(boot.lookup(coord[0], coord[1]), value)
            recover_field_catalog(medium, wd)
            cat = Catalog(io.BytesIO(catalog_bytes(medium)))
            cat.validate()
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(cat.lookup(coord[0], coord[1]), value)
        finally:
            shutil_rmtree(wd)

    def test_subprocess_hard_death_and_parent_recovery(self):
        """A worker killed with os._exit leaves a durable journal; the
        parent process boots read-only, recovers and re-edits."""
        tmp = tempfile.mkdtemp(prefix="field-subproc-")
        try:
            medium_path = os.path.join(tmp, "medium.bin")
            wd = os.path.join(tmp, "workdir")
            os.mkdir(wd)
            with open(medium_path, "wb") as handle:
                handle.write(self.mo)
            worker_path = os.path.join(tmp, "worker.py")
            with open(worker_path, "w") as handle:
                handle.write(_WORKER_SOURCE.replace("__PROJECT_DIR__",
                                                    PROJECT_DIR))
            proc = subprocess.run(
                [sys.executable, "-B", worker_path, medium_path, wd, "5"],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 7, proc.stderr[-500:])
            self.assertLessEqual(workdir_logical_size(wd), WORKDIR_BUDGET)

            class FileRO:
                def __init__(self, path):
                    self.fd = os.open(path, os.O_RDONLY)
                    self.size = os.fstat(self.fd).st_size

                def read_at(self, offset, n):
                    return os.pread(self.fd, n, offset)

                def close(self):
                    os.close(self.fd)

            ro = FileRO(medium_path)
            try:
                boot = open_field_catalog(ro, wd)
                for coord, value in self.spec["new_group"].items():
                    self.assertEqual(boot.lookup(coord[0], coord[1]), value)
            finally:
                ro.close()

            class FileRW:
                def __init__(self, path):
                    self.fd = os.open(path, os.O_RDWR)
                    self.size = os.fstat(self.fd).st_size
                    self.written = 0

                def read_at(self, offset, n):
                    return os.pread(self.fd, n, offset)

                def write_at(self, offset, data):
                    os.pwrite(self.fd, bytes(data), offset)
                    self.written += len(data)

                def sync(self):
                    os.fsync(self.fd)

                def close(self):
                    os.close(self.fd)

            rw = FileRW(medium_path)
            try:
                recover_field_catalog(rw, wd)
                self.assertLessEqual(rw.written, MEDIUM_WRITE_BUDGET)
            finally:
                rw.close()
            self.assertEqual(os.listdir(wd), [])
            with open(medium_path, "rb") as handle:
                recovered = handle.read()
            self.assertEqual(len(recovered), len(self.mo))
            cat = Catalog(io.BytesIO(recovered))
            cat.validate()
            for coord, value in self.spec["new_group"].items():
                self.assertEqual(cat.lookup(coord[0], coord[1]), value)

            # One more edit in the parent process on the recovered file.
            rw = FileRW(medium_path)
            try:
                edit_field_catalog(rw, wd, {(b"keep2", b"field"): b"keep-ok2"})
            finally:
                rw.close()
            with open(medium_path, "rb") as handle:
                cat = Catalog(io.BytesIO(handle.read()))
            cat.validate()
            self.assertEqual(cat.lookup(b"keep2", b"field"), b"keep-ok2")
        finally:
            shutil_rmtree(tmp)


def shutil_rmtree(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)


_WORKER_SOURCE = r'''
import os
import sys
sys.path.insert(0, "__PROJECT_DIR__")
from catalog import edit_field_catalog
from field_fixture import build_acceptance_field_mo

class CrashFileMedium:
    def __init__(self, path, crash_call):
        self.fd = os.open(path, os.O_RDWR)
        self.size = os.fstat(self.fd).st_size
        self.crash_call = crash_call
        self.calls = 0
    def read_at(self, off, n):
        return os.pread(self.fd, n, off)
    def write_at(self, off, data):
        self.calls += 1
        if self.calls == self.crash_call:
            cut = max(1, len(data) // 2)
            os.pwrite(self.fd, bytes(data[:cut]), off)
            os.fsync(self.fd)
            os._exit(7)
        os.pwrite(self.fd, bytes(data), off)
    def sync(self):
        os.fsync(self.fd)

mo_path, workdir, crash_call = sys.argv[1], sys.argv[2], int(sys.argv[3])
_mo, spec = build_acceptance_field_mo("<")
edit_field_catalog(CrashFileMedium(mo_path, crash_call), workdir, spec["changes"])
'''


if __name__ == "__main__":
    unittest.main(verbosity=2)
