import io
import os
import struct
import tempfile
import unittest

from catalog import (
    Catalog,
    InvalidCatalog,
    LiveCatalog,
    MAX_CATALOG_ENTRIES,
    MAX_CATALOG_SIZE,
)
from sample import BIG_COUNT, BIG_LARGE, BIG_LARGE_SIZE, big_catalog, build_mo, fixture


class ForwardSource:
    """Forward-only body: read(n) may return short reads and never seeks."""

    def __init__(self, data, chunk=7, paused=None):
        self._buf = memoryview(data)
        self._chunk = chunk
        self._paused = paused  # callable gate consulted between chunks
        self.read_calls = 0
        self.closed_by_catalog = False

    def read(self, n):
        assert n > 0
        if self._paused is not None:
            self._paused()  # block until the test releases the gate
        self.read_calls += 1
        take = min(n, self._chunk, len(self._buf))
        piece = self._buf[:take]
        self._buf = self._buf[take:]
        return bytes(piece)


def workdir_size(path):
    """Sum logical file sizes, including deleted files still held open."""
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            full = os.path.join(root, name)
            try:
                total += os.stat(full).st_size
            except FileNotFoundError:
                pass
    fd_dir = "/proc/self/fd"
    if os.path.isdir(fd_dir):
        for fd in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith(path + os.sep) and " (deleted)" in target:
                try:
                    total += os.fstat(int(fd)).st_size
                except OSError:
                    pass
    return total


class LiveCatalogTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.workdir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def publish(self, live, data, **kwargs):
        source = ForwardSource(data, **kwargs)
        live.publish(source)
        return source

    def test_forward_only_source_and_exact_lookup_semantics(self):
        data = fixture()
        live = LiveCatalog(self.workdir)
        source = self.publish(live, data, chunk=3)
        self.assertGreater(source.read_calls, 1)
        batch = live.open_batch()
        self.assertEqual(batch.lookup(b"Archive"), "归档".encode())
        self.assertEqual(batch.lookup(b"Archive", b"menu"), "移入档案".encode())
        self.assertEqual(batch.lookup(b"paused"), b"")
        self.assertIsNone(batch.lookup(b"missing"))
        self.assertIsNone(batch.lookup(b"Archive", b"dialog"))
        with self.assertRaises(ValueError):
            batch.lookup(b"bad\x00key")
        batch.close()
        with self.assertRaises(ValueError):
            batch.lookup(b"Archive")
        batch.close()  # idempotent

    def test_no_batch_before_first_version(self):
        live = LiveCatalog(self.workdir)
        with self.assertRaises(LookupError):
            live.open_batch()

    def test_batches_pin_their_version_while_new_versions_go_live(self):
        versions = [fixture(messages={
            b"ctx\x04term": [b"a", b"b", b"c"][v],
            **({b"state": b"present"} if v == 0 else
               ({b"state": b""} if v == 2 else {})),
            b"common": b"same",
        }) for v in range(3)]
        live = LiveCatalog(self.workdir)
        self.publish(live, versions[0])
        batch_a = live.open_batch()
        self.assertEqual(batch_a.lookup(b"term", b"ctx"), b"a")
        self.assertEqual(batch_a.lookup(b"state"), b"present")
        self.publish(live, versions[1])
        batch_b = live.open_batch()
        self.assertEqual(batch_b.lookup(b"term", b"ctx"), b"b")
        self.assertIsNone(batch_b.lookup(b"state"))
        self.assertEqual(batch_a.lookup(b"term", b"ctx"), b"a")  # still A
        self.publish(live, versions[2])
        batch_c = live.open_batch()
        self.assertEqual(batch_c.lookup(b"term", b"ctx"), b"c")
        self.assertEqual(batch_c.lookup(b"state"), b"")
        self.assertEqual(batch_b.lookup(b"term", b"ctx"), b"b")
        self.assertEqual(batch_a.lookup(b"term", b"ctx"), b"a")
        for batch, word in ((batch_a, b"a"), (batch_b, b"b"), (batch_c, b"c")):
            self.assertEqual(batch.lookup(b"common"), b"same")
        # Close out of order; surviving batches keep their pinned version.
        batch_b.close()
        self.assertEqual(batch_a.lookup(b"term", b"ctx"), b"a")
        self.assertEqual(batch_c.lookup(b"term", b"ctx"), b"c")
        batch_a.close()
        self.assertEqual(batch_c.lookup(b"term", b"ctx"), b"c")
        batch_c.close()

    def test_queries_continue_on_pinned_version_during_publish(self):
        gate = threading.Event()
        live = LiveCatalog(self.workdir)
        self.publish(live, fixture())
        batch = live.open_batch()
        gate.clear()
        thread = threading.Thread(
            target=lambda: live.publish(
                ForwardSource(fixture(messages={b"k": b"v2"}), paused=gate.wait)))
        thread.start()
        try:
            # Publish is blocked mid-stream; the open A batch stays readable.
            self.assertEqual(batch.lookup(b"Archive"), "归档".encode())
        finally:
            gate.set()
            thread.join()
        self.assertEqual(live.open_batch().lookup(b"k"), b"v2")
        self.assertEqual(batch.lookup(b"Archive"), "归档".encode())
        batch.close()

    def test_new_batch_during_publish_serves_current_version(self):
        gate = threading.Event()
        live = LiveCatalog(self.workdir)
        self.publish(live, fixture(messages={b"current": b"live"}))
        gate.clear()
        thread = threading.Thread(
            target=lambda: live.publish(
                ForwardSource(fixture(messages={b"next": b"soon"}),
                              paused=gate.wait)))
        thread.start()
        try:
            # While B is still streaming, a fresh batch serves current A.
            fresh = live.open_batch()
            self.assertEqual(fresh.lookup(b"current"), b"live")
            self.assertIsNone(fresh.lookup(b"next"))
        finally:
            gate.set()
            thread.join()
        # After B lands, another new batch sees B while the old one keeps A.
        self.assertIsNone(fresh.lookup(b"next"))
        self.assertEqual(live.open_batch().lookup(b"next"), b"soon")
        fresh.close()

    def test_rejected_candidate_keeps_live_version_and_is_retryable(self):
        live = LiveCatalog(self.workdir)
        self.publish(live, fixture())
        batch = live.open_batch()
        truncated = fixture()[:-5]
        with self.assertRaises(InvalidCatalog):
            self.publish(live, truncated)
        self.assertEqual(batch.lookup(b"Archive"), "归档".encode())
        # No incoming leftovers and another candidate succeeds immediately.
        self.assertFalse(any(name.startswith("incoming-")
                             for name in os.listdir(self.workdir)))
        self.publish(live, fixture(messages={b"k": b"v"}))
        self.assertEqual(live.open_batch().lookup(b"k"), b"v")
        self.assertEqual(batch.lookup(b"Archive"), "归档".encode())
        batch.close()

    def test_oversize_and_overcount_are_rejected(self):
        live = LiveCatalog(self.workdir)
        with self.assertRaises(InvalidCatalog):
            live.publish(ForwardSource(b"x" * (MAX_CATALOG_SIZE + 1)))
        self.assertEqual(workdir_size(self.workdir), 0)
        # Fabricate a header claiming more than 180032 entries.
        bogus = struct.pack("<7I", 0x950412DE, 0, MAX_CATALOG_ENTRIES + 1,
                            28, 28, 0, 0)
        with self.assertRaises(InvalidCatalog):
            self.publish(live, bogus)

    def test_read_oserror_propagates_and_state_is_retryable(self):
        class Exploding:
            def read(self, n):
                raise OSError("connection reset")

        live = LiveCatalog(self.workdir)
        with self.assertRaises(OSError):
            live.publish(Exploding())
        self.assertEqual(workdir_size(self.workdir), 0)
        # The store transaction was rolled back; a valid publish still works.
        self.publish(live, fixture(messages={b"k": b"v"}))
        self.assertEqual(live.open_batch().lookup(b"k"), b"v")

    def test_both_byte_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                live = LiveCatalog(os.path.join(self.workdir, f"bo-{order}"))
                self.publish(live, fixture(order=order))
                batch = live.open_batch()
                self.assertEqual(batch.lookup(b"Archive", b"menu"),
                                 "移入档案".encode())
                batch.close()

    def test_three_version_acceptance_retention_budget(self):
        live = LiveCatalog(self.workdir)
        payload_a, payload_b, payload_c = (big_catalog(v) for v in range(3))
        for payload in (payload_a, payload_b, payload_c):
            self.assertLessEqual(len(payload), MAX_CATALOG_SIZE)
        self.publish(live, payload_a)
        batch_a = live.open_batch()
        size_a = workdir_size(self.workdir)

        # Reject a truncated candidate between A and B; nothing is retained.
        before_b = workdir_size(self.workdir)
        with self.assertRaises(InvalidCatalog):
            self.publish(live, payload_b[:len(payload_b) // 2])
        self.assertEqual(workdir_size(self.workdir), before_b)

        self.publish(live, payload_b)
        batch_b = live.open_batch()
        size_ab = workdir_size(self.workdir)
        self.assertLessEqual(size_ab, 30 * 1024 * 1024)
        # All three generations return their own values.
        self.assertEqual(batch_a.lookup(b"term", b"context"), b"alpha")
        self.assertEqual(batch_b.lookup(b"term", b"context"), b"bravo")
        self.assertEqual(batch_a.lookup(b"state-key"), b"present-A")
        self.assertIsNone(batch_b.lookup(b"state-key"))

        self.publish(live, payload_c)
        batch_c = live.open_batch()
        size_abc = workdir_size(self.workdir)
        self.assertLessEqual(size_abc, 30 * 1024 * 1024)
        self.assertEqual(batch_c.lookup(b"term", b"context"), b"charlie")
        self.assertEqual(batch_c.lookup(b"state-key"), b"")

        # Exhaustive spot checks across the 180k small entries and bulk rows.
        # The 15 bulk rows are byte-identical across all three versions.
        for batch in (batch_a, batch_b, batch_c):
            for index in (0, 1, BIG_COUNT // 2, BIG_COUNT - 1):
                self.assertEqual(batch.lookup(f"msg{index:06d}".encode()),
                                 b"v" + str(index).encode())
            for index in range(BIG_LARGE):
                row = batch.lookup(f"bulk{index:02d}".encode())
                self.assertEqual(len(row), BIG_LARGE_SIZE)
                self.assertEqual(row[:4], b"bulk")

        # B closes first; A and C remain valid and A is still retained.
        batch_b.close()
        size_after_b = workdir_size(self.workdir)
        self.assertLessEqual(size_after_b, 30 * 1024 * 1024)
        self.assertEqual(batch_a.lookup(b"term", b"context"), b"alpha")
        self.assertEqual(batch_c.lookup(b"term", b"context"), b"charlie")

        # After every history batch closes, retention must approach a
        # standalone publish of the current version (+256 KiB slack).
        batch_a.close()
        solo_dir = os.path.join(self.workdir, "solo")
        standalone = LiveCatalog(solo_dir)
        standalone.publish(ForwardSource(payload_c, chunk=1 << 16))
        solo_size = workdir_size(solo_dir)
        incremental_size = sum(
            os.path.getsize(os.path.join(root, name))
            for root, _, files in os.walk(self.workdir)
            if os.path.commonpath([root, solo_dir]) != solo_dir
            for name in files)
        delta = incremental_size - solo_size
        self.assertLessEqual(delta, 256 * 1024)
        self.assertEqual(batch_c.lookup(b"term", b"context"), b"charlie")
        batch_c.close()


import threading  # noqa: E402  (used by event-based tests above)


if __name__ == "__main__":
    unittest.main()
