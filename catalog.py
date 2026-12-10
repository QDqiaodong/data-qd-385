"""Look up raw translations in revision-0 GNU MO catalogs.

``Catalog`` reads a single seekable MO file.  ``LiveCatalog`` accepts a
forward-only response body in ``publish()`` and keeps several validated
versions side by side.  A batch pins the version that was current when it was
opened and keeps serving that version even after newer revisions go live.

Storage model
-------------
Every catalog image is split into 1 KiB content-addressed blocks kept in the
work directory.  Blocks shared between versions (unchanged entries, identical
table blocks) are stored once and reference counted.  Each version's manifest
lists the exact blocks of its virtual MO image and is itself memory mapped,
so large descriptor tables never have to reside on the Python heap.

When every batch on an older history version is closed, that version is
reclaimed immediately.  Once only the current version remains, it is rebuilt
in the same order as a standalone publish (compaction), so the retained
footprint converges to that of a single freshly published catalog.

Sealed archive indexes (``seal_archive`` / ``ArchiveRecovery``) solve the
separate problem of an MO whose opening structure is gone on both offline
copies.  The seal stores original keys, translation locations and a keyed
BLAKE2b credential per 4 KiB value-pool page -- never the translations --
under one authenticating digest.  Recovery trusts a page only when a copy
returns the exact sealed bytes, heals silent per-page divergence across the
two copies, reports jointly missing pages as unrecoverable values and can
re-export a single complete context as an independent MO.
"""

import bisect
import hashlib
import hmac
import io
import mmap
import os
import struct
import tempfile
from array import array
from collections import OrderedDict
from _thread import allocate_lock

MAX_CATALOG_SIZE = 24 * 1024 * 1024
MAX_CATALOG_ENTRIES = 180032
MAX_DELTA_SIZE = 32 * 1024 * 1024

_BLOCK = 1024
_DIGEST = 16
_FD_CACHE = 64
_STREAM_CHUNK = 1 << 20
_MANIFEST_MAGIC = b"LMC2"


class InvalidCatalog(ValueError):
    pass


class Catalog:
    def __init__(self, source):
        self.source = source
        self.size = source.seek(0, os.SEEK_END)
        header = self.read(0, 28)
        magic = header[:4]
        if magic == b"\xde\x12\x04\x95":
            self.order = "<"
        elif magic == b"\x95\x04\x12\xde":
            self.order = ">"
        else:
            raise InvalidCatalog("unknown MO magic")
        _, revision, self.count, self.keys, self.values, hash_count, hash_offset = struct.unpack(
            self.order + "7I", header
        )
        if revision != 0:
            raise InvalidCatalog("only MO revision 0 is supported")
        tables = [(0, 28)]
        for offset, length in ((self.keys, 8 * self.count), (self.values, 8 * self.count),
                               (hash_offset, 4 * hash_count)):
            if length:
                self.bounds(offset, length)
                tables.append((offset, offset + length))
        self.tables = sorted(tables)
        if any(end > start for (_, end), (start, _) in zip(self.tables, self.tables[1:])):
            raise InvalidCatalog("overlapping MO tables")

    def bounds(self, offset, length):
        if offset + length > self.size:
            raise InvalidCatalog("MO range exceeds file size")

    def read(self, offset, length):
        self.bounds(offset, length)
        self.source.seek(offset)
        data = self.source.read(length)
        if len(data) != length:
            raise InvalidCatalog("short MO read")
        return data

    def entry(self, table, index):
        length, offset = struct.unpack(self.order + "2I", self.read(table + 8 * index, 8))
        if length > 1024 * 1024:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        end = offset + length + 1
        if any(offset < table_end and start < end for start, table_end in self.tables):
            raise InvalidCatalog("MO entry overlaps a table")
        data = self.read(offset, length + 1)
        if data[-1] != 0:
            raise InvalidCatalog("MO entry has no terminator")
        return data[:-1]

    def validate(self):
        previous = None
        for index in range(self.count):
            key = self.entry(self.keys, index)
            if previous is not None and key <= previous:
                raise InvalidCatalog("MO keys are not strictly sorted")
            self.entry(self.values, index)
            previous = key
        return self.count

    def lookup(self, key, context=None):
        """Return raw bytes or None. Use validate() once for an untrusted catalog."""
        parts = (key,) if context is None else (context, key)
        if any(not isinstance(part, bytes) or b"\x00" in part or b"\x04" in part for part in parts):
            raise ValueError("singular key and context must be unqualified bytes")
        wanted = b"\x04".join(parts)
        low, high = 0, self.count
        while low < high:
            middle = (low + high) // 2
            actual = self.entry(self.keys, middle)
            if actual == wanted:
                return self.entry(self.values, middle)
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
        return None


class _MMapSource:
    """Seekable read adapter over a regular file.

    A full-file mapping would make the whole (up to 24 MiB) candidate
    resident while ``validate()`` walks every entry, inflating the RSS
    high-water mark.  Instead the file is mapped through a small sliding
    window so the resident set stays bounded regardless of catalog size.
    """

    _WINDOW = 1 << 20  # 1 MiB

    def __init__(self, fd, size):
        self._fd = fd
        self._size = size
        self._pos = 0
        self._win_start = -1
        self._win = None

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = self._size + offset
        return self._pos

    def _ensure_window(self, offset):
        start = (offset // self._WINDOW) * self._WINDOW
        if start == self._win_start:
            return
        if self._win is not None:
            self._win.close()
        length = min(self._WINDOW, self._size - start)
        self._win = mmap.mmap(self._fd, length, access=mmap.ACCESS_READ,
                              offset=start)
        self._win_start = start

    def read(self, length=-1):
        if length is None or length < 0:
            length = self._size - self._pos
        end = min(self._pos + length, self._size)
        out = bytearray()
        while self._pos < end:
            self._ensure_window(self._pos)
            local = self._pos - self._win_start
            take = min(end - self._pos, len(self._win) - local)
            out.extend(self._win[local:local + take])
            self._pos += take
        return bytes(out)

    def close(self):
        if self._win is not None:
            self._win.close()
            self._win = None


def _stream_forward(source, dst, limit):
    """Copy a forward-only source to EOF.  ``read`` is only called with n > 0."""
    written = 0
    while True:
        chunk = source.read(min(_STREAM_CHUNK, limit - written + 1))
        if not chunk:
            return written
        written += len(chunk)
        if written > limit:
            raise InvalidCatalog("catalog exceeds 24 MiB")
        dst.write(chunk)


def _digest_bytes(data):
    if len(data) < _BLOCK:
        data = bytes(data) + b"\x00" * (_BLOCK - len(data))
    return hashlib.blake2b(data, digest_size=_DIGEST).digest()


# Manifest header is exactly 32 bytes, little endian, hand-laid out:
#   magic(4) order(1) pad(1) count(4) tables_end(4) pool_base(4)
#   n_meta(4) n_pool(4) pool_len(4) pad(4)
_HEADER_SIZE = 32


def _pack_header(magic, order_code, count, tables_end, pool_base,
                 pool_len, n_meta, n_pool):
    out = bytearray(_HEADER_SIZE)
    out[0:4] = magic
    out[4] = order_code
    # out[5] padding
    struct.pack_into("<I", out, 6, count)
    struct.pack_into("<I", out, 10, tables_end)
    struct.pack_into("<I", out, 14, pool_base)
    struct.pack_into("<I", out, 18, n_meta)
    struct.pack_into("<I", out, 22, n_pool)
    struct.pack_into("<I", out, 26, pool_len)
    return bytes(out)


def _unpack_header(mm):
    buf = mm[:_HEADER_SIZE]
    return (
        buf[0:4],
        buf[4],
        struct.unpack_from("<I", buf, 6)[0],    # count
        struct.unpack_from("<I", buf, 10)[0],   # tables_end
        struct.unpack_from("<I", buf, 14)[0],   # pool_base
        struct.unpack_from("<I", buf, 26)[0],   # pool_len
        struct.unpack_from("<I", buf, 18)[0],   # n_meta
        struct.unpack_from("<I", buf, 22)[0],   # n_pool
    )


class _BlockStore:
    """Content-addressed, reference counted 1 KiB block files in the workdir.

    All blocks are stored as full 1024-byte files (short tails are zero
    padded) under ``blocks/<hex digest>``.  A block disappears as soon as its
    reference count reaches zero.  Reference changes made while a candidate is
    being built form a transaction: a rejected candidate leaves the store
    exactly as it was before ``publish()``.
    """

    def __init__(self, workdir):
        self._dir = os.path.join(workdir, "blocks")
        os.makedirs(self._dir, exist_ok=True)
        self._refs = {}          # committed reference counts
        self._delta = {}         # deltas of the in-flight transaction
        self._created = set()    # block files created by that transaction
        self._fds = OrderedDict()
        self._io_lock = allocate_lock()

    # -- transactions -------------------------------------------------------
    def begin(self):
        return object()

    def _track(self, digest, delta):
        self._delta[digest] = self._delta.get(digest, 0) + delta

    def commit(self):
        for digest, delta in self._delta.items():
            count = self._refs.get(digest, 0) + delta
            if count:
                self._refs[digest] = count
            else:
                self._refs.pop(digest, None)
        self._delta.clear()
        self._created.clear()

    def commit_with_reclaim(self):
        """Fold deltas into baseline counts and delete blocks reaching zero."""
        for digest, delta in self._delta.items():
            count = self._refs.get(digest, 0) + delta
            if count > 0:
                self._refs[digest] = count
            else:
                self._refs.pop(digest, None)
                self._delete(digest)
        self._delta.clear()
        self._created.clear()

    def rollback(self):
        for digest, delta in self._delta.items():
            count = self._refs.get(digest, 0) + delta
            if count > 0:
                self._refs[digest] = count
            else:
                self._refs.pop(digest, None)
        for digest in self._created:
            if digest not in self._refs:
                self._delete(digest)
        self._delta.clear()
        self._created.clear()

    # -- writes -------------------------------------------------------------
    def _path(self, digest):
        return os.path.join(self._dir, digest.hex())

    def add_block(self, data):
        """Store one (possibly short) 1 KiB block; return its digest.

        A new file is created only when no live version references the block
        yet.  Every call adds one reference.
        """
        stored = bytes(data)
        if len(stored) < _BLOCK:
            stored += b"\x00" * (_BLOCK - len(stored))
        digest = _digest_bytes(stored)
        baseline = self._refs.get(digest, 0)
        if baseline == 0 and digest not in self._created:
            try:
                fd = os.open(self._path(digest),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                try:
                    os.write(fd, stored)
                finally:
                    os.close(fd)
                self._created.add(digest)
        self._track(digest, 1)
        return digest

    # -- reads --------------------------------------------------------------
    def read_block(self, digest, offset, length):
        # The lock spans pread so reclamation can never close an fd in use.
        with self._io_lock:
            fd = self._fds.pop(digest, None)
            if fd is None:
                fd = os.open(self._path(digest), os.O_RDONLY)
            self._fds[digest] = fd
            while len(self._fds) > _FD_CACHE:
                _, old = self._fds.popitem(last=False)
                os.close(old)
            return os.pread(fd, length, offset)

    # -- reclamation --------------------------------------------------------
    @staticmethod
    def tally(images_or_digests):
        """Count digest occurrences, preserving repeats within an image."""
        counts = {}
        for item in images_or_digests:
            digests = item.all_digests() if hasattr(item, "all_digests") else item
            for digest in digests:
                counts[digest] = counts.get(digest, 0) + 1
        return counts

    def release(self, digest):
        count = self._refs.get(digest, 0) - 1
        if count <= 0:
            self._refs.pop(digest, None)
            self._delete(digest)
        else:
            self._refs[digest] = count

    def _delete(self, digest):
        with self._io_lock:
            fd = self._fds.pop(digest, None)
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(self._path(digest))
        except FileNotFoundError:
            pass

    def close(self):
        with self._io_lock:
            while self._fds:
                _, fd = self._fds.popitem()
                os.close(fd)


class _Image:
    """An immutable virtual MO image described by an mmap'd manifest.

    Manifest layout::

        32-byte header: magic(4) order(1) pad(1) count(I) tables_end(I)
                        pool_base(I) n_meta(I) n_pool(I) pool_len(I) pad(4)
        n_meta * 16 bytes: content digests of the 1 KiB meta blocks
        n_pool * 16 bytes: content digests of the 1 KiB pool blocks

    Virtual image::

        [0, tables_end)          header + key/value descriptor tables
        [tables_end, pool_base)  synthesized zero padding
        [pool_base, pool_base+pool_len) entry text pool (1 KiB blocks)
    """

    __slots__ = ("path", "mm", "order", "count", "tables_end", "pool_base",
                 "pool_len", "n_meta", "n_pool", "_meta_off", "_pool_off")

    def __init__(self, path):
        self.path = path
        fd = os.open(path, os.O_RDONLY)
        try:
            self.mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        finally:
            os.close(fd)
        (magic, order_code, self.count, self.tables_end, self.pool_base,
         self.pool_len, self.n_meta, self.n_pool) = _unpack_header(self.mm)
        if magic != _MANIFEST_MAGIC:
            raise InvalidCatalog("corrupt version manifest")
        self.order = "<" if order_code == 0 else ">"
        self._meta_off = 32
        self._pool_off = self._meta_off + self.n_meta * _DIGEST

    def meta_digest(self, block):
        off = self._meta_off + block * _DIGEST
        return self.mm[off:off + _DIGEST]

    def pool_digest(self, block):
        off = self._pool_off + block * _DIGEST
        return self.mm[off:off + _DIGEST]

    def all_digests(self):
        mm = self.mm
        for off in range(self._meta_off,
                         self._pool_off + self.n_pool * _DIGEST, _DIGEST):
            yield mm[off:off + _DIGEST]

    def size(self):
        return self.pool_base + self.pool_len

    def close(self):
        self.mm.close()
        os.unlink(self.path)


class _VirtualSource:
    """Seekable MO image assembled from the blocks listed by an image."""

    def __init__(self, store, version):
        self._store = store
        self._version = version
        self._pos = 0

    def _image(self):
        return self._version.image

    @property
    def size(self):
        return self._image().size()

    def seek(self, offset, whence=os.SEEK_SET):
        size = self.size
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = size + offset
        return self._pos

    def read(self, length=-1):
        if length is None or length < 0:
            length = self.size - self._pos
        image = self._image()
        store = self._store
        out = bytearray()
        while length > 0 and self._pos < image.size():
            pos = self._pos
            if pos < image.tables_end:
                block = pos // _BLOCK
                local = pos % _BLOCK
                take = min(length, _BLOCK - local, image.tables_end - pos)
                chunk = store.read_block(image.meta_digest(block), local, take)
            elif pos < image.pool_base:
                take = min(length, image.pool_base - pos)
                chunk = b"\x00" * take
            else:
                pool_off = pos - image.pool_base
                block = pool_off // _BLOCK
                local = pool_off % _BLOCK
                take = min(length, _BLOCK - local,
                           image.pool_len - pool_off)
                chunk = store.read_block(image.pool_digest(block), local, take)
            if not chunk:
                break
            out.extend(chunk)
            self._pos += len(chunk)
            length -= len(chunk)
        return bytes(out)


class _Version:
    """A published revision; the underlying image can be swapped atomically."""

    __slots__ = ("image", "batches")

    def __init__(self, image):
        self.image = image
        self.batches = 0


class _Batch:
    __slots__ = ("_catalog", "_version", "_reader", "_closed")

    def __init__(self, catalog, version):
        self._catalog = catalog
        self._version = version
        version.batches += 1
        self._reader = Catalog(_VirtualSource(catalog._store, version))
        self._closed = False

    def lookup(self, key, context=None):
        if self._closed:
            raise ValueError("batch is closed")
        with self._catalog._lock:
            return self._reader.lookup(key, context)

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._catalog._close_batch(self._version)


class LiveCatalog:
    """Publish forward-only MO streams and serve version-pinned batches."""

    def __init__(self, workdir):
        self._workdir = os.path.abspath(os.fspath(workdir))
        os.makedirs(self._workdir, exist_ok=True)
        self._store = _BlockStore(self._workdir)
        self._versions = []          # oldest first, current version last
        self._serial = 0
        self._had_history = False    # true once >1 version coexisted
        # Number of publish builds currently reading the previous image.
        # While nonzero, compaction must not repack that image underneath.
        self._build_active = 0
        self._lock = allocate_lock()
        # Serialises candidate submission and the block-store transaction.
        # Held across the whole publish, but never by lookup/open, so batch
        # queries stay available while a publish is in flight.
        self._publish_lock = allocate_lock()

    # -- public API ---------------------------------------------------------
    def publish(self, source):
        """Read ``source`` from its current position to EOF and publish it.

        The caller owns ``source`` and is responsible for closing it.  An
        invalid, truncated or oversized candidate raises ``InvalidCatalog``;
        an ``OSError`` raised while reading propagates unchanged.  On failure
        every previously published version stays available and another
        candidate may be submitted immediately.

        The slow stream read, validation and image build run without the
        instance lock, so open batches can keep looking up their pinned
        versions and new batches can be opened while a publish is in flight.
        Only the final atomic version swap briefly takes the lock.
        """
        store = self._store
        candidate_path = None
        source_view = None
        data_fd = None
        manifest_path = None
        digest_scratch = None
        # Serialise candidate submission and the block-store transaction.
        # This lock is never taken by lookup/open_batch, so batch queries
        # stay available while a publish is in flight.
        with self._publish_lock:
            try:
                store.begin()
                fd, candidate_path = tempfile.mkstemp(
                    prefix="incoming-", dir=self._workdir)
                with os.fdopen(fd, "wb", closefd=True) as dst:
                    size = _stream_forward(source, dst, MAX_CATALOG_SIZE)
                if size == 0:
                    raise InvalidCatalog("empty catalog")
                data_fd = os.open(candidate_path, os.O_RDONLY)
                source_view = _MMapSource(data_fd, size)
                reader = Catalog(source_view)
                if reader.count > MAX_CATALOG_ENTRIES:
                    raise InvalidCatalog("MO entry count exceeds 180032")
                reader.validate()

                with self._lock:
                    previous = self._versions[-1].image if self._versions else None
                    self._build_active += 1
                try:
                    built = self._build_image(reader, previous)
                    digest_scratch = built["digest_path"]
                    manifest_path = self._write_manifest(built)
                    digest_scratch = None  # consumed and removed by writer
                    image = _Image(manifest_path)
                finally:
                    with self._lock:
                        self._build_active -= 1

                with self._lock:
                    store.commit()
                    source_view.close()
                    source_view = None
                    os.close(data_fd)
                    data_fd = None
                    os.unlink(candidate_path)
                    candidate_path = None
                    version = _Version(image)
                    self._versions.append(version)
                    self._reclaim_locked(allow_compaction=False)
            except BaseException:
                store.rollback()
                if source_view is not None:
                    source_view.close()
                if data_fd is not None:
                    try:
                        os.close(data_fd)
                    except OSError:
                        pass
                if manifest_path is not None:
                    try:
                        os.unlink(manifest_path)
                    except OSError:
                        pass
                if digest_scratch is not None:
                    try:
                        os.unlink(digest_scratch)
                    except OSError:
                        pass
                if candidate_path is not None:
                    try:
                        os.unlink(candidate_path)
                    except OSError:
                        pass
                raise

    def open_batch(self):
        with self._lock:
            if not self._versions:
                raise LookupError("no catalog version has been published yet")
            version = self._versions[-1]
            return _Batch(self, version)

    def close(self):
        with self._lock:
            for version in self._versions:
                self._discard_image(version.image)
            self._versions.clear()
            self._store.close()

    # -- image construction -------------------------------------------------
    def _build_image(self, candidate, previous):
        """Assemble block digests for a validated catalog.

        Entry text that is unchanged from the previous image reuses its pool
        blocks; everything else is appended as new blocks.  The pool is a
        global, append-only, block-aligned region, so descriptors address it
        by ``pool_base + global pool offset``.
        """
        store = self._store
        count = candidate.count
        tables_end = 28 + 16 * count
        pool_base = tables_end + (-tables_end % _BLOCK)
        prev_reader = (Catalog(_VirtualSource(store, _PrevHolder(previous)))
                       if previous is not None else None)
        n_meta = pool_base // _BLOCK
        # Upper bound on pool blocks: previous blocks plus one new block per
        # entry (key and value), used only to size the scratch digest file.
        prev_n_pool = previous.n_pool if previous is not None else 0
        max_pool = prev_n_pool + 2 * count + 1
        # Both descriptor tables and the digest lists live in mmap-backed
        # scratch files, so multi-MiB working sets never sit on the Python
        # heap at once.
        scratch_fd, scratch_path = tempfile.mkstemp(
            prefix="tables-", dir=self._workdir)
        digest_fd, digest_path = tempfile.mkstemp(
            prefix="digests-", dir=self._workdir)
        try:
            os.ftruncate(scratch_fd, pool_base)
            os.ftruncate(digest_fd, (n_meta + max_pool) * _DIGEST)
            tables_mm = mmap.mmap(scratch_fd, pool_base,
                                  access=mmap.ACCESS_WRITE)
            digest_mm = mmap.mmap(digest_fd, (n_meta + max_pool) * _DIGEST,
                                  access=mmap.ACCESS_WRITE)
        finally:
            os.close(scratch_fd)
            os.close(digest_fd)
        try:
            # Pool digests start after the reserved meta region.
            pool_cursor = n_meta * _DIGEST
            if previous is not None:
                # Keep the prefix of the shared global pool block sequence.
                # The new image references every one of these blocks, so each
                # gains a reference; appended blocks are counted separately.
                for i in range(previous.n_pool):
                    digest = previous.pool_digest(i)
                    digest_mm[pool_cursor:pool_cursor + _DIGEST] = digest
                    pool_cursor += _DIGEST
                    store._track(digest, 1)
            global_pool_len = previous.pool_len if previous is not None else 0
            key_table_off = 28
            value_table_off = 28 + 8 * count
            pending = bytearray()

            def append_text(data):
                nonlocal global_pool_len, pool_cursor
                start = global_pool_len + len(pending)
                view = memoryview(data + b"\x00")
                while view:
                    room = _BLOCK - len(pending)
                    pending.extend(view[:room])
                    view = view[room:]
                    if len(pending) == _BLOCK:
                        block = bytes(pending)
                        digest = store.add_block(block)
                        digest_mm[pool_cursor:pool_cursor + _DIGEST] = digest
                        pool_cursor += _DIGEST
                        pending.clear()
                        global_pool_len += _BLOCK
                return start

            order = candidate.order
            i = j = 0
            while i < count:
                cand_key = candidate.entry(candidate.keys, i)
                cand_value = candidate.entry(candidate.values, i)
                key_pool = value_pool = None
                if prev_reader is not None:
                    while j < prev_reader.count:
                        prev_key = prev_reader.entry(prev_reader.keys, j)
                        if prev_key >= cand_key:
                            break
                        j += 1
                    if j < prev_reader.count and prev_key == cand_key:
                        _, key_virtual = struct.unpack(
                            prev_reader.order + "2I",
                            prev_reader.read(prev_reader.keys + 8 * j, 8))
                        key_pool = key_virtual - previous.pool_base
                        prev_value = prev_reader.entry(prev_reader.values, j)
                        if prev_value == cand_value:
                            _, value_virtual = struct.unpack(
                                prev_reader.order + "2I",
                                prev_reader.read(prev_reader.values + 8 * j, 8))
                            value_pool = value_virtual - previous.pool_base
                        j += 1
                if key_pool is None:
                    key_pool = append_text(cand_key)
                if value_pool is None:
                    value_pool = append_text(cand_value)
                struct.pack_into(order + "2I", tables_mm,
                                 key_table_off + 8 * i,
                                 len(cand_key), pool_base + key_pool)
                struct.pack_into(order + "2I", tables_mm,
                                 value_table_off + 8 * i,
                                 len(cand_value), pool_base + value_pool)
                i += 1

            if pending:
                digest = store.add_block(bytes(pending))
                digest_mm[pool_cursor:pool_cursor + _DIGEST] = digest
                pool_cursor += _DIGEST
                global_pool_len += _BLOCK
                pending.clear()

            struct.pack_into(order + "7I", tables_mm, 0, 0x950412DE, 0,
                             count, 28, 28 + 8 * count, 0, 0)
            # Bytes in [tables_end, pool_base) stay zero from ftruncate,
            # matching the synthesized padding in the virtual image.
            for off in range(0, pool_base, _BLOCK):
                block = tables_mm[off:off + _BLOCK]
                digest_mm[(off // _BLOCK) * _DIGEST:
                          (off // _BLOCK) * _DIGEST + _DIGEST] = \
                    store.add_block(block)
            n_pool = (pool_cursor - n_meta * _DIGEST) // _DIGEST
        finally:
            tables_mm.close()
            digest_mm.close()
            # The tables scratch is fully consumed into content blocks.
            # The digest scratch survives in ``digest_path`` for the manifest
            # writer; publish() unlinks it on failure and _write_manifest()
            # removes it on success.
            try:
                os.unlink(scratch_path)
            except OSError:
                pass
        return {
            "order": 0 if order == "<" else 1,
            "count": count,
            "tables_end": tables_end,
            "pool_base": pool_base,
            "pool_len": global_pool_len,
            "n_meta": n_meta,
            "n_pool": n_pool,
            "digest_path": digest_path,
        }

    def _write_manifest(self, built):
        self._serial += 1
        path = os.path.join(self._workdir, f"v{self._serial:08d}.manifest")
        header = _pack_header(
            _MANIFEST_MAGIC, built["order"], built["count"],
            built["tables_end"], built["pool_base"], built["pool_len"],
            built["n_meta"], built["n_pool"])
        digest_bytes = (built["n_meta"] + built["n_pool"]) * _DIGEST
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, header)
            with open(built["digest_path"], "rb") as src:
                remaining = digest_bytes
                while remaining:
                    chunk = src.read(min(1 << 20, remaining))
                    if not chunk:
                        raise InvalidCatalog("short digest scratch read")
                    os.write(fd, chunk)
                    remaining -= len(chunk)
        finally:
            os.close(fd)
        try:
            os.unlink(built["digest_path"])
        except OSError:
            pass
        return path

    # -- reclamation and compaction -----------------------------------------
    def _close_batch(self, version):
        with self._lock:
            version.batches -= 1
            self._reclaim_locked(allow_compaction=True)

    def _reclaim_locked(self, allow_compaction):
        if len(self._versions) > 1:
            self._had_history = True
        survivors = []
        for index, version in enumerate(self._versions):
            if index == len(self._versions) - 1 or version.batches:
                survivors.append(version)
            else:
                self._discard_image(version.image)
        self._versions = survivors
        # Compaction only runs when history is released by closing batches,
        # never in the middle of publishing a new version, and never while a
        # build is still reading the image that would be repacked.
        if (allow_compaction and not self._build_active
                and len(self._versions) == 1 and self._had_history):
            self._compact_locked(self._versions[0])
            self._had_history = False

    def _discard_image(self, image):
        store = self._store
        for digest in image.all_digests():
            store.release(digest)
        image.close()

    def _compact_locked(self, version):
        """Rebuild the sole surviving image in standalone publish order."""
        store = self._store
        old_image = version.image
        reader = Catalog(_VirtualSource(store, version))
        reader.validate()
        # Building with no previous image reproduces exactly the layout of a
        # first publish on an empty store.  All block accounting happens in
        # one transaction so shared blocks keep the correct net count.
        built = self._build_image(reader, None)
        manifest_path = self._write_manifest(built)
        new_image = _Image(manifest_path)
        old_counts = store.tally([old_image])
        new_counts = store.tally([new_image])
        for digest, multiplicity in old_counts.items():
            store._track(digest, -multiplicity)
        for digest, multiplicity in new_counts.items():
            store._track(digest, multiplicity)
        # Swap first so batches bound to this version read the new image.
        version.image = new_image
        store.commit_with_reclaim()
        old_image.close()


class _PrevHolder:
    """Adapts an _Image to the _VirtualSource version interface."""

    __slots__ = ("image",)

    def __init__(self, image):
        self.image = image


# ---------------------------------------------------------------------------
# Random-access catalog deltas
#
# The delta is a single byte stream addressed through ``patch.read_at``.
# Its layout is:
#
#   64-byte header (little endian)
#   plan table:   target_count * 3 bytes, one 24-bit word per target entry
#   special table: special_count * 32 bytes, fixed-size locator records
#   key payload:   key bytes of entries whose key is not inherited from base
#   value payload: value bytes of every changed/new value
#
# A plan word whose top bit (0x800000) is clear is the base index of an
# entry whose key *and* value are byte-identical to that base entry.  A plan
# word with that bit set holds the index of a special record describing an
# entry whose key or value (or both) live in the delta payloads.  Lookup
# performs an ordinary binary search over the target key sequence, resolving
# only the ~log2(count) plan records and key ranges it touches; materialize
# walks the whole plan and rebuilds the publisher's canonical fixed-layout MO.
# ---------------------------------------------------------------------------

DELTA_MAGIC = b"DMODLT01"
DELTA_FORMAT_VERSION = 1
DELTA_HEADER_SIZE = 64
DELTA_SPECIAL_RECORD_SIZE = 32
DELTA_PLAN_RECORD_SIZE = 3          # 24-bit plan words: indices fit in 18 bits
_DELTA_REF_BIT = 1 << 31            # in a special locator: payload offset vs base index
_DELTA_PLAN_SPECIAL_BIT = 1 << 23   # in a 24-bit plan word: special vs plain base index
_DELTA_INDEX_MASK = (1 << 31) - 1
_DELTA_PLAN_INDEX_MASK = (1 << 23) - 1
_DELTA_MAX_ENTRY = 1024 * 1024    # same per-entry bound as Catalog.entry


def _normalize_source(source):
    """Return ``(seekable_binary_source, closer)``.

    Paths and raw bytes are wrapped/opened by us and the returned closer
    releases them; caller-owned file-like objects are returned unchanged
    with ``closer is None`` because streams belong to the caller.
    """
    if isinstance(source, Catalog):
        return source, None
    if isinstance(source, (str, os.PathLike)):
        handle = open(os.fspath(source), "rb")
        return handle, handle.close
    if isinstance(source, (bytes, bytearray, memoryview)):
        stream = io.BytesIO(bytes(source))
        return stream, stream.close
    return source, None


def _write_dest(dest, data):
    """Write ``data`` to a path or a caller-owned binary file object."""
    if isinstance(dest, (str, os.PathLike)):
        with open(os.fspath(dest), "wb") as handle:
            handle.write(data)
    else:
        dest.write(data)


def _check_delta_input(catalog):
    """Enforce size/count limits and the publisher's fixed MO layout.

    The accepted image is exactly::

        28-byte header | key table (8*n) | value table (8*n)
        | key pool (keys in table order, each NUL terminated, tight)
        | value pool (values in table order, each NUL terminated, tight)

    with hash count and hash offset both zero and no gap or trailing byte.
    """
    if catalog.size > MAX_CATALOG_SIZE:
        raise InvalidCatalog("MO exceeds 24 MiB")
    if catalog.count > MAX_CATALOG_ENTRIES:
        raise InvalidCatalog("MO entry count exceeds 180032")
    header = catalog.read(0, 28)
    _magic, revision, count, keys_off, values_off, hash_count, hash_off = \
        struct.unpack(catalog.order + "7I", header)
    if revision != 0:
        raise InvalidCatalog("only MO revision 0 is supported")
    if hash_count != 0 or hash_off != 0:
        raise InvalidCatalog("delta inputs must carry no hash table")
    if keys_off != 28:
        raise InvalidCatalog("delta inputs must use the fixed table layout")
    if values_off != 28 + 8 * count:
        raise InvalidCatalog("delta inputs must use the fixed table layout")

    key_pool_start = 28 + 16 * count
    if key_pool_start > catalog.size:
        raise InvalidCatalog("MO pools exceed file size")
    cursor = key_pool_start
    for index in range(count):
        length, offset = struct.unpack(
            catalog.order + "2I", catalog.read(catalog.keys + 8 * index, 8))
        if length > _DELTA_MAX_ENTRY:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        if offset != cursor:
            raise InvalidCatalog("key pool is not tightly packed in table order")
        if catalog.read(offset + length, 1) != b"\x00":
            raise InvalidCatalog("MO key entry has no NUL terminator")
        cursor += length + 1
    value_pool_start = cursor
    for index in range(count):
        length, offset = struct.unpack(
            catalog.order + "2I", catalog.read(catalog.values + 8 * index, 8))
        if length > _DELTA_MAX_ENTRY:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        if offset != cursor:
            raise InvalidCatalog("translation pool is not tightly packed "
                                  "in table order")
        if catalog.read(offset + length, 1) != b"\x00":
            raise InvalidCatalog("MO translation entry has no NUL terminator")
        cursor += length + 1
    if cursor != catalog.size:
        raise InvalidCatalog("MO has gaps or trailing bytes")


def _encode_delta(base, target):
    """Build the delta byte stream from two validated canonical catalogs."""
    order_code = 0 if target.order == "<" else 1
    base_count = base.count
    target_count = target.count

    plan = bytearray()
    specials = bytearray()
    key_payload = bytearray()
    value_payload = bytearray()

    def add_special(key_ref, key_len, val_ref, val_len, target_index):
        record_index = len(specials) // DELTA_SPECIAL_RECORD_SIZE
        specials.extend(struct.pack(
            "<8I", key_ref, key_len, val_ref, val_len,
            target_index, 0, 0, 0))
        return record_index

    base_index = 0
    base_key = base.entry(base.keys, 0) if base_count else None
    for target_index in range(target_count):
        target_key = target.entry(target.keys, target_index)
        while base_index < base_count and base_key < target_key:
            base_index += 1
            base_key = (base.entry(base.keys, base_index)
                        if base_index < base_count else None)
        if base_index < base_count and base_key == target_key:
            # Same key in both revisions.  The key itself is always inherited.
            target_value = target.entry(target.values, target_index)
            base_value = base.entry(base.values, base_index)
            if target_value == base_value:
                plan.extend(base_index.to_bytes(DELTA_PLAN_RECORD_SIZE, "little"))
            else:
                value_offset = len(value_payload)
                value_payload.extend(target_value)
                sid = add_special(
                    base_index, 0,
                    _DELTA_REF_BIT | value_offset, len(target_value),
                    target_index)
                word = _DELTA_PLAN_SPECIAL_BIT | sid
                plan.extend(word.to_bytes(DELTA_PLAN_RECORD_SIZE, "little"))
            base_index += 1
            if base_index < base_count:
                base_key = base.entry(base.keys, base_index)
        else:
            # Brand-new key (and therefore a new translation) in target.
            target_value = target.entry(target.values, target_index)
            key_offset = len(key_payload)
            key_payload.extend(target_key)
            value_offset = len(value_payload)
            value_payload.extend(target_value)
            sid = add_special(
                _DELTA_REF_BIT | key_offset, len(target_key),
                _DELTA_REF_BIT | value_offset, len(target_value),
                target_index)
            word = _DELTA_PLAN_SPECIAL_BIT | sid
            plan.extend(word.to_bytes(DELTA_PLAN_RECORD_SIZE, "little"))

    plan_off = DELTA_HEADER_SIZE
    plan_len = len(plan)
    special_off = plan_off + plan_len
    special_len = len(specials)
    key_off = special_off + special_len
    key_len = len(key_payload)
    value_off = key_off + key_len
    value_len = len(value_payload)
    total_size = value_off + value_len

    header = bytearray(DELTA_HEADER_SIZE)
    header[0:8] = DELTA_MAGIC
    header[8] = DELTA_FORMAT_VERSION
    header[9] = order_code
    struct.pack_into("<H", header, 10, DELTA_HEADER_SIZE)
    struct.pack_into(
        "<13I", header, 12,
        base_count, target_count,
        plan_off, plan_len,
        special_off, special_len,
        key_off, key_len,
        value_off, value_len,
        total_size, base.size, 0)

    delta = bytes(header) + bytes(plan) + bytes(specials) + \
        bytes(key_payload) + bytes(value_payload)
    if len(delta) != total_size:
        raise InvalidCatalog("internal delta layout error")
    return delta


def build_delta(base, target, dest):
    """Write a random-access delta from canonical ``base`` to canonical
    ``target`` into ``dest`` (a path or binary writable object).

    Both inputs are complete revision-0 GNU MO files in either byte order,
    at most 24 MiB / 180032 entries, using the fixed tight layout described
    in the module docstring.  Anything failing that profile or
    ``Catalog.validate()`` raises ``InvalidCatalog``.  Caller-owned streams
    are never closed.
    """
    base_source, base_close = _normalize_source(base)
    target_source, target_close = _normalize_source(target)
    try:
        if isinstance(base, Catalog):
            base_catalog = base
        else:
            base_catalog = Catalog(base_source)
        if isinstance(target, Catalog):
            target_catalog = target
        else:
            target_catalog = Catalog(target_source)
        _check_delta_input(base_catalog)
        _check_delta_input(target_catalog)
        base_catalog.validate()
        target_catalog.validate()
        delta = _encode_delta(base_catalog, target_catalog)
        if len(delta) > MAX_DELTA_SIZE:
            raise InvalidCatalog("delta exceeds 32 MiB")
        _write_dest(dest, delta)
        return delta
    finally:
        if base_close is not None:
            base_close()
        if target_close is not None:
            target_close()


class DeltaCatalog:
    """Random-access view of a catalog revision described by a delta patch.

    ``base`` is the complete old MO the publisher used (path, bytes or
    seekable binary object); ``patch`` exposes ``size`` and
    ``read_at(offset, n)`` over the delta bytes and may return short reads.
    Lookups have the same byte/context contract as :class:`Catalog` and
    always answer with the new revision: deleted keys yield ``None`` and
    empty translations yield ``b""``.

    Only the ranges a lookup actually needs are fetched; a transport or
    format failure for those ranges raises ``InvalidCatalog`` and leaves the
    object usable for other keys and for retries after recovery.
    """

    __slots__ = (
        "_patch", "_size", "_header", "_order", "_base_count", "_count",
        "_plan_off", "_plan_len", "_special_off", "_special_count",
        "_key_off", "_key_len", "_value_off", "_value_len",
        "_base", "_base_source", "_base_close",
    )

    def __init__(self, base, patch):
        if not hasattr(patch, "read_at") or not hasattr(patch, "size"):
            raise InvalidCatalog("patch must provide size and read_at(offset, n)")
        self._patch = patch
        try:
            self._size = int(patch.size)
        except (TypeError, ValueError) as exc:
            raise InvalidCatalog("patch size is not an integer") from exc
        if self._size > MAX_DELTA_SIZE:
            raise InvalidCatalog("delta exceeds 32 MiB")
        if self._size < DELTA_HEADER_SIZE:
            raise InvalidCatalog("delta is shorter than its header")

        # The header read is the only eager patch access; everything else is
        # fetched lazily per lookup/materialize.
        self._header = self._read_patch(0, DELTA_HEADER_SIZE)
        self._parse_header()

        if isinstance(base, Catalog):
            self._base = base
            self._base_source = None
            self._base_close = None
        else:
            source, closer = _normalize_source(base)
            try:
                base_catalog = Catalog(source)
            except BaseException:
                if closer is not None:
                    closer()
                raise
            self._base_source = source
            self._base_close = closer
            self._base = base_catalog

    # -- patch transport ----------------------------------------------------
    def _read_patch(self, offset, length):
        """Read exactly ``length`` patch bytes, reassembling short reads.

        Any inability to deliver the full range (empty result, persistent
        short read, out-of-bounds request or transport exception) is reported
        as :class:`InvalidCatalog`.
        """
        if length < 0 or offset < 0 or offset + length > self._size:
            raise InvalidCatalog("delta range outside patch size")
        result = bytearray()
        pos = offset
        remaining = length
        while remaining:
            try:
                chunk = self._patch.read_at(pos, remaining)
            except InvalidCatalog:
                raise
            except Exception as exc:  # remote transport failures are uniform
                raise InvalidCatalog("delta transport read failed") from exc
            if chunk is None:
                raise InvalidCatalog("delta transport returned no bytes")
            try:
                chunk = bytes(chunk)
            except (TypeError, ValueError) as exc:
                raise InvalidCatalog("delta read_at returned non-bytes") from exc
            if not chunk:
                break
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            result.extend(chunk)
            pos += len(chunk)
            remaining -= len(chunk)
        if remaining:
            raise InvalidCatalog("delta transport truncated")
        return bytes(result)

    def _parse_header(self):
        header = self._header
        if header[:8] != DELTA_MAGIC:
            raise InvalidCatalog("invalid delta magic")
        version = header[8]
        order_code = header[9]
        header_size = struct.unpack_from("<H", header, 10)[0]
        fields = struct.unpack_from("<13I", header, 12)
        (base_count, target_count, plan_off, plan_len, special_off,
         special_len, key_off, key_len, value_off, value_len,
         delta_size, _base_size, _flags) = fields
        if version != DELTA_FORMAT_VERSION or header_size != DELTA_HEADER_SIZE:
            raise InvalidCatalog("unsupported delta format version")
        if order_code not in (0, 1):
            raise InvalidCatalog("invalid delta byte order code")
        if base_count > MAX_CATALOG_ENTRIES or target_count > MAX_CATALOG_ENTRIES:
            raise InvalidCatalog("delta entry count exceeds 180032")
        if delta_size != self._size:
            raise InvalidCatalog("delta header size does not match patch size")
        if plan_len != target_count * DELTA_PLAN_RECORD_SIZE:
            raise InvalidCatalog("invalid delta plan length")
        if special_len % DELTA_SPECIAL_RECORD_SIZE:
            raise InvalidCatalog("invalid delta special table length")
        special_count = special_len // DELTA_SPECIAL_RECORD_SIZE
        if special_count > target_count:
            raise InvalidCatalog("invalid delta special table count")
        sections = ((plan_off, plan_len), (special_off, special_len),
                    (key_off, key_len), (value_off, value_len))
        previous_end = DELTA_HEADER_SIZE
        for off, length in sections:
            if off < previous_end or off + length > delta_size:
                raise InvalidCatalog("delta section out of bounds")
            previous_end = off + length
        self._order = "<" if order_code == 0 else ">"
        self._base_count = base_count
        self._count = target_count
        self._plan_off = plan_off
        self._plan_len = plan_len
        self._special_off = special_off
        self._special_count = special_count
        self._key_off = key_off
        self._key_len = key_len
        self._value_off = value_off
        self._value_len = value_len

    # -- locator resolution -------------------------------------------------
    def _plan_word(self, index):
        if index < 0 or index >= self._count:
            raise InvalidCatalog("delta plan index out of range")
        raw = self._read_patch(
            self._plan_off + DELTA_PLAN_RECORD_SIZE * index,
            DELTA_PLAN_RECORD_SIZE)
        return int.from_bytes(raw, "little")

    def _special_record(self, sid):
        if sid < 0 or sid >= self._special_count:
            raise InvalidCatalog("delta special record index out of range")
        raw = self._read_patch(
            self._special_off + DELTA_SPECIAL_RECORD_SIZE * sid,
            DELTA_SPECIAL_RECORD_SIZE)
        values = struct.unpack("<8I", raw)
        key_ref, key_len, val_ref, val_len, target_index, _r1, _r2, _r3 = values
        if key_len > _DELTA_MAX_ENTRY or val_len > _DELTA_MAX_ENTRY:
            raise InvalidCatalog("delta entry exceeds 1 MiB")
        if target_index >= self._count:
            raise InvalidCatalog("delta special record target index invalid")
        return key_ref, key_len, val_ref, val_len

    def _resolve_ref(self, ref, length, pool_off, pool_len, base_table):
        """Fetch the bytes named by a special-record locator."""
        if ref & _DELTA_REF_BIT:
            offset = ref & _DELTA_INDEX_MASK
            if length > _DELTA_MAX_ENTRY:
                raise InvalidCatalog("delta entry exceeds 1 MiB")
            if offset + length > pool_len:
                raise InvalidCatalog("delta payload range is invalid")
            return self._read_patch(pool_off + offset, length)
        base_index = ref
        if base_index >= self._base.count:
            raise InvalidCatalog("delta references unknown base entry")
        return self._base.entry(base_table, base_index)

    def _target_key(self, index):
        word = self._plan_word(index)
        if not (word & _DELTA_PLAN_SPECIAL_BIT):
            if word >= self._base.count:
                raise InvalidCatalog("delta plan references unknown base key")
            return self._base.entry(self._base.keys, word)
        sid = word & _DELTA_PLAN_INDEX_MASK
        key_ref, key_len, _val_ref, _val_len = self._special_record(sid)
        return self._resolve_ref(
            key_ref, key_len, self._key_off, self._key_len, self._base.keys)

    def _target_value(self, index):
        word = self._plan_word(index)
        if not (word & _DELTA_PLAN_SPECIAL_BIT):
            if word >= self._base.count:
                raise InvalidCatalog("delta plan references unknown base value")
            return self._base.entry(self._base.values, word)
        sid = word & _DELTA_PLAN_INDEX_MASK
        _key_ref, _key_len, val_ref, val_len = self._special_record(sid)
        return self._resolve_ref(
            val_ref, val_len, self._value_off, self._value_len,
            self._base.values)

    # -- public API ---------------------------------------------------------
    def lookup(self, key, context=None):
        """Return the new-revision translation bytes, ``b""`` or ``None``.

        The byte/context validation and binary-search contract match
        :meth:`Catalog.lookup` exactly.  A missing or unreadable delta range
        raises :class:`InvalidCatalog`; no lookup state is cached, so the
        same instance can query unrelated keys and retry the failed key
        once transport recovers.
        """
        parts = (key,) if context is None else (context, key)
        if any(not isinstance(part, bytes) or b"\x00" in part or b"\x04" in part
               for part in parts):
            raise ValueError("singular key and context must be unqualified bytes")
        wanted = b"\x04".join(parts)
        low, high = 0, self._count
        while low < high:
            middle = (low + high) // 2
            actual = self._target_key(middle)
            if actual == wanted:
                return self._target_value(middle)
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
        return None

    def materialize(self, dest):
        """Write the complete target MO, byte-identical to the publisher's
        target file, to ``dest`` (a path or binary writable object).

        The result is a standalone revision-0 GNU MO readable by
        :class:`Catalog` and gettext.  Only the lengths/offsets are computed
        first; entry bytes are then streamed in canonical pool order so the
        full catalog never has to reside on the heap.
        """
        count = self._count
        order = self._order
        key_table_off = 28
        value_table_off = 28 + 8 * count
        key_pool_off = value_table_off + 8 * count

        key_lengths = [0] * count
        value_lengths = [0] * count
        key_cursor = 0
        value_cursor = 0
        key_offsets = [0] * count
        value_offsets = [0] * count
        for index in range(count):
            word = self._plan_word(index)
            if word & _DELTA_PLAN_SPECIAL_BIT:
                key_ref, key_len, val_ref, val_len = self._special_record(
                    word & _DELTA_PLAN_INDEX_MASK)
                if key_ref & _DELTA_REF_BIT:
                    klen = key_len
                else:
                    klen, _koff = struct.unpack(
                        self._base.order + "2I",
                        self._base.read(self._base.keys + 8 * key_ref, 8))
                if val_ref & _DELTA_REF_BIT:
                    vlen = val_len
                else:
                    vlen, _voff = struct.unpack(
                        self._base.order + "2I",
                        self._base.read(self._base.values + 8 * val_ref, 8))
            else:
                base_index = word
                klen, _koff = struct.unpack(
                    self._base.order + "2I",
                    self._base.read(self._base.keys + 8 * base_index, 8))
                vlen, _voff = struct.unpack(
                    self._base.order + "2I",
                    self._base.read(self._base.values + 8 * base_index, 8))
            if klen > _DELTA_MAX_ENTRY or vlen > _DELTA_MAX_ENTRY:
                raise InvalidCatalog("MO entry exceeds 1 MiB")
            key_lengths[index] = klen
            value_lengths[index] = vlen
            key_offsets[index] = key_cursor
            value_offsets[index] = value_cursor
            key_cursor += klen + 1
            value_cursor += vlen + 1

        key_pool_len = key_cursor
        tables = bytearray(16 * count)
        for index in range(count):
            struct.pack_into(
                order + "2I", tables, 8 * index,
                key_lengths[index], key_pool_off + key_offsets[index])
            struct.pack_into(
                order + "2I", tables, 8 * count + 8 * index,
                value_lengths[index],
                key_pool_off + key_pool_len + value_offsets[index])
        header = struct.pack(
            order + "7I", 0x950412DE, 0, count,
            key_table_off, value_table_off, 0, 0)

        if isinstance(dest, (str, os.PathLike)):
            handle = open(os.fspath(dest), "wb")
        else:
            handle = dest
        opened = isinstance(dest, (str, os.PathLike))
        try:
            handle.write(header)
            handle.write(bytes(tables))
            for index in range(count):
                handle.write(self._target_key(index))
                handle.write(b"\x00")
            for index in range(count):
                handle.write(self._target_value(index))
                handle.write(b"\x00")
        finally:
            if opened:
                handle.close()

    def close(self):
        """Release a base stream opened from a path/bytes by this object."""
        if self._base_close is not None:
            self._base_close()
            self._base_close = None
            self._base_source = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


# ---------------------------------------------------------------------------
# Sealed archive indexes and two-copy recovery
#
# ``seal_archive`` snapshots a complete, healthy MO into a self-contained
# trusted index.  The index stores original keys, the location of every
# translation and integrity credentials (BLAKE2b page digests) for the
# underlying image, but never the translations themselves or any reversible
# encoding of them.  ``ArchiveRecovery`` later reconstructs translations from
# two degraded read-only copies of that exact image: the copies' header
# pages may be gone, and each needed 4 KiB page is trusted only when a copy
# returns the exact full byte string whose digest the index sealed.
#
# Index layout (all integers little endian; a BLAKE2b keyed digest covers
# every index byte except the 32-byte digest field):
#
#   64-byte header, then
#   n_pages * 16-byte page records, then
#   n_entries * 16-byte entry records, then
#   key bytes, tightly packed in entry order.
# ---------------------------------------------------------------------------

ARCHIVE_MAGIC = b"MOSEAL01"
_ARCHIVE_VERSION = 1
_ARCHIVE_HEADER_SIZE = 64
_ARCHIVE_ENTRY_RECORD = 12
_ARCHIVE_DIGEST = 32
_ARCHIVE_CREDENTIAL = 8
_ARCHIVE_PAGE = 4096
_ARCHIVE_MAX_KEY = 255
_ARCHIVE_MAX_METADATA = 4096
_MAX_CONTEXT_LINES = 1024
_MAX_CONTEXT_VALUE_BYTES = 160 * 1024


def _check_sealed_key(raw):
    """Validate the key shape accepted by ``Catalog.lookup``.

    Allowed forms are an unqualified singular key (no NUL, no EOT) or a
    context-qualified key ``context + b'\\x04' + key`` with both sides
    non-empty; the empty key is reserved for the global metadata row.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise InvalidCatalog("MO keys must be bytes")
    raw = bytes(raw)
    if b"\x00" in raw:
        raise InvalidCatalog("MO keys must be NUL free")
    if len(raw) > _ARCHIVE_MAX_KEY:
        raise InvalidCatalog("MO original key exceeds 255 bytes")
    if not raw:
        return
    sep = raw.find(b"\x04")
    if sep < 0:
        return
    if sep == 0 or sep == len(raw) - 1 or raw.find(b"\x04", sep + 1) >= 0:
        raise InvalidCatalog("MO context key is not a context EOT key pair")


def seal_archive(source):
    """Seal a complete, healthy revision-0 MO and return its trusted index.

    The input must satisfy the same fixed layout as ``build_delta``: up to
    24 MiB / 180032 entries, either byte order, no hash table, tightly packed
    key and translation pools, original keys at most 255 bytes, translations
    at most the regular 1 MiB per-entry limit, and an optional ``b""`` global
    metadata row of at most 4 KiB including its terminator.  Keys must use
    only the unqualified or context-qualified singular shapes accepted by
    ``Catalog.lookup``.  Anything else raises :class:`InvalidCatalog`.

    The stream belongs to the caller and is never closed; a stream opened by
    this function (path or raw bytes input) is closed before returning.
    """
    handle, closer = _normalize_source(source)
    try:
        catalog = handle if isinstance(handle, Catalog) else Catalog(handle)
        if catalog.size > MAX_CATALOG_SIZE:
            raise InvalidCatalog("MO exceeds 24 MiB")
        if catalog.count > MAX_CATALOG_ENTRIES:
            raise InvalidCatalog("MO entry count exceeds 180032")
        _check_delta_input(catalog)
        catalog.validate()
        order = catalog.order
        count = catalog.count

        total_pages = (catalog.size + _ARCHIVE_PAGE - 1) // _ARCHIVE_PAGE
        # The translation pool is tightly packed in table order and ends at
        # EOF, so its start is the offset of the first value descriptor.
        # An empty catalog has no value pool at all.
        if count:
            _first_len, value_region_start = struct.unpack(
                order + "2I", catalog.read(catalog.values, 8))
            base_page = value_region_start // _ARCHIVE_PAGE
        else:
            value_region_start = catalog.size
            base_page = total_pages
        if base_page > 0xFFFF:
            raise InvalidCatalog("MO value pool starts beyond 65535 pages")
        seen_pages = set()
        entry_records = bytearray()
        key_blob = bytearray()
        meta_index = 0xFFFFFFFF
        total_value_bytes = 0

        for index in range(count):
            key = catalog.entry(catalog.keys, index)
            value = catalog.entry(catalog.values, index)
            if len(value) > _DELTA_MAX_ENTRY:
                raise InvalidCatalog("MO translation exceeds 1 MiB")
            _check_sealed_key(key)
            if not key:
                if meta_index != 0xFFFFFFFF:
                    raise InvalidCatalog("duplicate empty MO key")
                if len(value) + 1 > _ARCHIVE_MAX_METADATA:
                    raise InvalidCatalog("global metadata exceeds 4 KiB")
                meta_index = index
            length, value_offset = struct.unpack(
                order + "2I",
                catalog.read(catalog.values + 8 * index, 8))
            if length != len(value):
                raise InvalidCatalog("MO translation length mismatch")
            span_end = value_offset + length + 1
            if value_offset < value_region_start or span_end > catalog.size:
                raise InvalidCatalog("MO translation lies outside the value pool")
            start_page = value_offset // _ARCHIVE_PAGE
            end_page = (span_end - 1) // _ARCHIVE_PAGE
            if end_page >= total_pages or start_page > 0xFFFF:
                raise InvalidCatalog("MO translation page range is invalid")
            entry_records.extend(struct.pack(
                "<IIHH", len(key), length,
                start_page - base_page, value_offset % _ARCHIVE_PAGE))
            key_blob.extend(key)
            total_value_bytes += length + 1
            for page in range(start_page, end_page + 1):
                seen_pages.add(page)

        # Tight packing to EOF means the value pages are the image suffix.
        if seen_pages != set(range(base_page, total_pages)):
            raise InvalidCatalog("MO value pool pages are not contiguous")
        n_pages = len(seen_pages)
        # A random-looking per-archive key makes the short per-page
        # credentials unforgeable without the trusted index.
        master_key = hashlib.blake2b(
            b"archive-page-key" + struct.pack("<I", count)
            + struct.pack("<I", base_page) + struct.pack("<I", total_pages)
            + struct.pack("<I", catalog.size),
            digest_size=_ARCHIVE_DIGEST).digest()
        # Value pages are the contiguous suffix [base_page, total_pages), so
        # local page id is the blob index and no per-page length table is
        # needed; only 8 credential bytes per page are stored.
        credential_blob = bytearray()
        for local in range(n_pages):
            page = base_page + local
            start = page * _ARCHIVE_PAGE
            block = catalog.read(
                start, min(_ARCHIVE_PAGE, catalog.size - start))
            credential_blob.extend(hashlib.blake2b(
                block, key=master_key,
                digest_size=_ARCHIVE_CREDENTIAL).digest())

        credential_end = _ARCHIVE_HEADER_SIZE + n_pages * _ARCHIVE_CREDENTIAL
        entry_end = credential_end + count * _ARCHIVE_ENTRY_RECORD
        key_blob_start = entry_end
        header = bytearray(_ARCHIVE_HEADER_SIZE)
        header[0:8] = ARCHIVE_MAGIC
        header[8] = _ARCHIVE_VERSION
        header[9] = 0 if order == "<" else 1
        struct.pack_into("<I", header, 12, count)
        struct.pack_into("<I", header, 16, n_pages)
        struct.pack_into("<I", header, 20, meta_index)
        struct.pack_into("<I", header, 24, base_page)
        struct.pack_into("<I", header, 28, total_pages)
        struct.pack_into("<I", header, 32, key_blob_start)
        struct.pack_into("<I", header, 36, len(key_blob))
        struct.pack_into("<I", header, 40, total_value_bytes)
        struct.pack_into("<I", header, 44, catalog.size)
        # bytes [48, 64) stay zero (reserved)

        body = bytes(header) + bytes(credential_blob) + \
            bytes(entry_records) + bytes(key_blob)
        if len(body) != key_blob_start + len(key_blob):
            raise InvalidCatalog("internal archive index layout error")
        # The outer digest authenticates the whole trusted index and locks
        # the derived page credential key to exactly this index.
        digest = hashlib.blake2b(
            body, digest_size=_ARCHIVE_DIGEST).digest()
        return digest + body
    finally:
        if closer is not None:
            closer()


class _ArchiveIndex:
    """Parsed, integrity-verified view of a sealed archive index."""

    __slots__ = ("order", "count", "n_pages", "meta_index", "base_page",
                 "total_pages", "image_size", "master_key",
                 "credential_blob", "_page_length", "key_lengths",
                 "value_lengths", "value_pages", "value_skips",
                 "key_starts", "key_blob")

    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise InvalidCatalog("archive index must be bytes")
        data = bytes(data)
        if len(data) < _ARCHIVE_HEADER_SIZE + _ARCHIVE_DIGEST:
            raise InvalidCatalog("archive index is truncated")
        digest = data[:_ARCHIVE_DIGEST]
        body = memoryview(data)[_ARCHIVE_DIGEST:]
        expected = hashlib.blake2b(
            bytes(body), digest_size=_ARCHIVE_DIGEST).digest()
        if not hmac.compare_digest(digest, expected):
            raise InvalidCatalog("archive index integrity check failed")
        if bytes(body[0:8]) != ARCHIVE_MAGIC:
            raise InvalidCatalog("invalid archive index magic")
        if body[8] != _ARCHIVE_VERSION:
            raise InvalidCatalog("unsupported archive index version")
        order_code = body[9]
        if order_code not in (0, 1):
            raise InvalidCatalog("invalid archive byte order code")
        (count, n_pages, meta_index, base_page, total_pages,
         key_blob_start, key_blob_len, total_value_bytes, image_size) = \
            struct.unpack_from("<9I", body, 12)
        if count > MAX_CATALOG_ENTRIES:
            raise InvalidCatalog("archive entry count exceeds 180032")
        if image_size > MAX_CATALOG_SIZE:
            raise InvalidCatalog("archive image exceeds 24 MiB")
        if meta_index != 0xFFFFFFFF and meta_index >= count:
            raise InvalidCatalog("archive metadata index out of range")
        if base_page > total_pages or n_pages > total_pages - base_page:
            raise InvalidCatalog("archive page table range is invalid")
        # The sealed value pool is the contiguous suffix of the image, so the
        # credential blob must cover exactly [base_page, total_pages).  An
        # empty catalog has no value pool (base_page == total_pages).
        if base_page + n_pages != total_pages:
            raise InvalidCatalog(
                "archive page table does not cover the whole value pool")
        if base_page > 0xFFFF or n_pages > 0xFFFF:
            raise InvalidCatalog("archive page count is out of range")
        credential_end = (
            _ARCHIVE_HEADER_SIZE + n_pages * _ARCHIVE_CREDENTIAL)
        entry_end = credential_end + count * _ARCHIVE_ENTRY_RECORD
        if key_blob_start != entry_end:
            raise InvalidCatalog("archive section layout is invalid")
        if key_blob_start + key_blob_len != len(body):
            raise InvalidCatalog("archive key blob length mismatch")
        self.order = "<" if order_code == 0 else ">"
        self.count = count
        self.n_pages = n_pages
        self.meta_index = meta_index
        self.base_page = base_page
        self.total_pages = total_pages
        self.image_size = image_size
        self.master_key = hashlib.blake2b(
            b"archive-page-key" + struct.pack("<I", count)
            + struct.pack("<I", base_page) + struct.pack("<I", total_pages)
            + struct.pack("<I", image_size),
            digest_size=_ARCHIVE_DIGEST).digest()
        # Page credentials are one fixed-width blob indexed by local page id;
        # the covered pages are the contiguous suffix of the image.
        self.credential_blob = bytes(
            body[_ARCHIVE_HEADER_SIZE:credential_end])

        def page_length(local):
            global_page = base_page + local
            return min(_ARCHIVE_PAGE,
                       image_size - global_page * _ARCHIVE_PAGE)

        self._page_length = page_length

        self.key_lengths = array("I")
        self.value_lengths = array("I")
        self.value_pages = array("H")
        self.value_skips = array("H")
        self.key_starts = array("I")
        key_cursor = 0
        value_byte_sum = 0
        previous_page_local = -1
        for row in range(count):
            klen, vlen, page_local, skip = struct.unpack_from(
                "<IIHH", body,
                credential_end + row * _ARCHIVE_ENTRY_RECORD)
            if klen > _ARCHIVE_MAX_KEY:
                raise InvalidCatalog("archive key exceeds 255 bytes")
            if vlen > _DELTA_MAX_ENTRY:
                raise InvalidCatalog("archive translation exceeds 1 MiB")
            if page_local >= n_pages:
                raise InvalidCatalog("archive entry references an unknown page")
            if skip >= _ARCHIVE_PAGE:
                raise InvalidCatalog("archive translation page offset is invalid")
            if page_local < previous_page_local:
                raise InvalidCatalog("archive entries are not page ordered")
            previous_page_local = page_local
            # A spanning translation must stay within the sealed page range;
            # the sealer already proved the descriptor geometry against the
            # image, so non-spanning offsets need no re-derivation here.
            if vlen + 1 > _ARCHIVE_PAGE and \
                    page_local + (skip + vlen) // _ARCHIVE_PAGE >= n_pages:
                raise InvalidCatalog("archive translation spans unknown pages")
            if key_cursor + klen > key_blob_len:
                raise InvalidCatalog("archive key blob is truncated")
            self.key_starts.append(key_cursor)
            self.key_lengths.append(klen)
            self.value_lengths.append(vlen)
            self.value_pages.append(page_local)
            self.value_skips.append(skip)
            key_cursor += klen
            value_byte_sum += vlen + 1
        if key_cursor != key_blob_len:
            raise InvalidCatalog("archive key blob has trailing bytes")
        if value_byte_sum != total_value_bytes:
            raise InvalidCatalog("archive translation byte total mismatch")
        self.key_blob = bytes(body[key_blob_start:
                                   key_blob_start + key_blob_len])

    def key(self, index):
        start = self.key_starts[index]
        return self.key_blob[start:start + self.key_lengths[index]]


class _IndexKeyView:
    """Sequence adapter so ``bisect`` can compare sealed keys without copies."""

    __slots__ = ("index",)

    def __init__(self, index):
        self.index = index

    def __getitem__(self, row):
        return self.index.key(row)

    def __len__(self):
        return self.index.count


class ArchiveRecovery:
    """Recover translations from two degraded copies of one sealed image."""

    def __init__(self, index, copies):
        parsed = _ArchiveIndex(index)
        self._index = parsed
        try:
            first, second = copies
        except (TypeError, ValueError):
            raise InvalidCatalog(
                "ArchiveRecovery needs exactly two read-only copies")
        for copy in (first, second):
            if not hasattr(copy, "size") or not hasattr(copy, "read_at"):
                raise InvalidCatalog(
                    "copies must provide size and read_at(offset, n)")
        try:
            size_a = int(first.size)
            size_b = int(second.size)
        except (TypeError, ValueError) as exc:
            raise InvalidCatalog("copy size is not an integer") from exc
        if size_a != size_b or size_a < 0:
            raise InvalidCatalog("the two copies must share one sealed size")
        if size_a != parsed.image_size:
            raise InvalidCatalog("copies do not match the sealed archive size")
        self._copies = (first, second)
        self._key_view = _IndexKeyView(parsed)
        # Good pages, keyed by local page id; bounded by the sealed page count.
        self._page_cache = {}

    # -- copy transport -----------------------------------------------------
    def _read_page_from(self, copy, offset, length):
        """Read one full page, reassembling benign positive short reads.

        A healthy copy may return fewer bytes than requested and simply
        needs another call at the next offset.  A faulty page ends early
        inside the 4 KiB region: once the readable prefix is exhausted the
        copy returns an empty result (or raises OSError), which marks the
        page missing.  No read ever crosses the aligned page boundary.
        """
        result = bytearray()
        pos = offset
        remaining = length
        while remaining:
            try:
                chunk = copy.read_at(pos, remaining)
            except OSError:
                return None
            if chunk is None:
                return None
            try:
                chunk = bytes(chunk)
            except (TypeError, ValueError):
                return None
            if not chunk:
                return None
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            if not chunk:  # a non-advancing copy can never finish the page
                return None
            result.extend(chunk)
            pos += len(chunk)
            remaining -= len(chunk)
        return bytes(result)

    def _fetch_page(self, local, good, missing):
        if local in good:
            return good[local]
        if local in missing:
            return None
        index = self._index
        global_page = index.base_page + local
        offset = global_page * _ARCHIVE_PAGE
        length = index._page_length(local)
        credential = index.credential_blob[
            local * _ARCHIVE_CREDENTIAL:
            (local + 1) * _ARCHIVE_CREDENTIAL]
        chosen = None
        for copy in (self._copies[global_page & 1],
                     self._copies[(global_page + 1) & 1]):
            block = self._read_page_from(copy, offset, length)
            # A bad page may short-read inside the page; treat any incomplete
            # delivery as a missing page for this copy.
            if block is not None and len(block) == length \
                    and hashlib.blake2b(
                        block, key=index.master_key,
                        digest_size=_ARCHIVE_CREDENTIAL).digest() == credential:
                chosen = block
                break
        if chosen is None:
            missing.add(local)
            return None
        good[local] = chosen
        self._page_cache[local] = chosen
        return chosen

    def _recover_value(self, row, good, missing):
        """Reassemble one translation, or return None when a page is missing."""
        index = self._index
        length = index.value_lengths[row]
        if length == 0:
            return b""
        start_local = index.value_pages[row]
        start_offset = index.value_skips[row]
        # The terminating NUL sits one byte past the translation; count pages
        # by walking byte positions inside the value pool.
        first_global = index.base_page + start_local
        end_global = (first_global * _ARCHIVE_PAGE
                      + start_offset + length) // _ARCHIVE_PAGE
        end_local = end_global - index.base_page
        if end_local >= index.n_pages:
            return None
        pieces = []
        cursor = start_offset
        remaining = length
        for local in range(start_local, end_local + 1):
            block = self._fetch_page(local, good, missing)
            if block is None:
                return None
            if local == end_local:
                pieces.append(block[cursor:cursor + remaining])
            else:
                pieces.append(block[cursor:])
                consumed = len(block) - cursor
                remaining -= consumed
                cursor = 0
        return b"".join(pieces)

    # -- public API ---------------------------------------------------------
    def inspect(self, context):
        """Return ``{unqualified key: value|None|b""}`` for one context."""
        if not isinstance(context, (bytes, bytearray)) or not context:
            raise ValueError("context must be non-empty bytes")
        context = bytes(context)
        if b"\x00" in context or b"\x04" in context:
            raise ValueError("context must be unqualified bytes")
        index = self._index
        low_marker = context + b"\x04"
        low = bisect.bisect_left(self._key_view, low_marker)
        # Any key with this context prefix sorts below context + EOT + 0xFF.
        high_marker = context + b"\x04\xff"
        high = bisect.bisect_left(self._key_view, high_marker, low)
        span = high - low
        if span > _MAX_CONTEXT_LINES:
            raise ValueError("context exceeds 1024 entries")
        total = sum(index.value_lengths[row] + 1 for row in range(low, high))
        if total > _MAX_CONTEXT_VALUE_BYTES:
            raise ValueError("context translations exceed 160 KiB")
        good = dict(self._page_cache)
        missing = set()
        result = {}
        prefix = len(low_marker)
        for row in range(low, high):
            key = index.key(row)
            value = self._recover_value(row, good, missing)
            result[key[prefix:]] = value
        self._page_cache.update(good)
        return result

    def export(self, context, dest):
        """Write a standalone context-only MO when every piece is recoverable.

        Returns ``True`` (and writes the same byte order as the sealed image)
        only when the context exists, every context translation is intact and
        the original global metadata row is recoverable or was never present.
        On any gap the target is left exactly as it was and ``False`` is
        returned.
        """
        if not isinstance(context, (bytes, bytearray)) or not context:
            raise ValueError("context must be non-empty bytes")
        context = bytes(context)
        if b"\x00" in context or b"\x04" in context:
            raise ValueError("context must be unqualified bytes")
        index = self._index
        low_marker = context + b"\x04"
        low = bisect.bisect_left(self._key_view, low_marker)
        high_marker = context + b"\x04\xff"
        high = bisect.bisect_left(self._key_view, high_marker, low)
        if low == high:
            return False
        span = high - low
        if span > _MAX_CONTEXT_LINES:
            raise ValueError("context exceeds 1024 entries")
        total = sum(index.value_lengths[row] + 1 for row in range(low, high))
        if total > _MAX_CONTEXT_VALUE_BYTES:
            raise ValueError("context translations exceed 160 KiB")
        good = dict(self._page_cache)
        missing = set()

        rows = []
        if index.meta_index != 0xFFFFFFFF:
            if self._recover_value(index.meta_index, good, missing) is None:
                self._page_cache.update(good)
                return False
            rows.append(index.meta_index)
        for row in range(low, high):
            if self._recover_value(row, good, missing) is None:
                self._page_cache.update(good)
                return False
            rows.append(row)

        # Everything needed is proven readable; build the canonical MO fully
        # in memory so a later write failure can never touch an existing
        # destination.
        order = index.order
        count = len(rows)
        key_table_off = 28
        value_table_off = 28 + 8 * count
        key_pool_off = value_table_off + 8 * count
        keys = [index.key(row) for row in rows]
        values = [self._recover_value(row, good, missing) for row in rows]
        key_pool_len = sum(len(key) + 1 for key in keys)
        key_cursor = value_cursor = 0
        tables = bytearray(16 * count)
        for slot in range(count):
            struct.pack_into(order + "2I", tables, 8 * slot,
                             len(keys[slot]), key_pool_off + key_cursor)
            struct.pack_into(
                order + "2I", tables, 8 * count + 8 * slot,
                len(values[slot]),
                key_pool_off + key_pool_len + value_cursor)
            key_cursor += len(keys[slot]) + 1
            value_cursor += len(values[slot]) + 1
        header = struct.pack(
            order + "7I", 0x950412DE, 0, count,
            key_table_off, value_table_off, 0, 0)
        image = bytearray(header)
        image.extend(tables)
        for key in keys:
            image.extend(key)
            image.append(0)
        for value in values:
            image.extend(value)
            image.append(0)
        # Independently readable: the delivered MO must pass the full reader.
        check = Catalog(io.BytesIO(bytes(image)))
        check.validate()

        if isinstance(dest, (str, os.PathLike)):
            with open(os.fspath(dest), "wb") as handle:
                handle.write(bytes(image))
        else:
            dest.write(bytes(image))
        self._page_cache.update(good)
        return True
