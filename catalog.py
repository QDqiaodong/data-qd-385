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
"""

import hashlib
import mmap
import os
import struct
import tempfile
from collections import OrderedDict
from _thread import allocate_lock

MAX_CATALOG_SIZE = 24 * 1024 * 1024
MAX_CATALOG_ENTRIES = 180032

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
