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

Fixed-length field media (``edit_field_catalog`` /
``open_field_catalog`` / ``recover_field_catalog``) add grouped in-place
translation edits to a medium that only exposes ``size``/``read_at`` (plus
``write_at``/``sync`` for maintenance).  An exact packer places the whole
group's new NUL-terminated segments in the bytes unused by the header,
tables, original strings and unchanged translations; a checksummed
write-ahead journal in the dedicated workdir makes a mid-edit power loss
bootable read-only as one consistent whole group, and recovery replays the
journal forward until the plain medium matches that view.

``PluralCatalog`` serves count-dependent translations from two caller-owned
seekable MO streams (a primary and a fallback) whose plural entries are
keyed by ``context EOT singular NUL plural`` and whose values hold the
NUL-separated plural forms.  Each side applies its own ``Plural-Forms``
rule; a side with an unusable header or rule is skipped, and per form a
missing/unreadable row, too many forms, a missing selected form or a
non-UTF-8 selected form defers to the other side.  ``export_device``
delivers a standalone GNU MO for a legacy terminal that knows a single
plural rule, but only when the rule classifies every legal count
losslessly for the requested originals.

``AbiCatalog`` handles GNU MO minor revision 1, where ``msgfmt`` keeps
``<inttypes.h>`` format directives as system dependent segments instead of
pre-expanding them.  A profile supplies the replacement text for each
segment a target ABI needs; ``lookup`` expands originals and translations
with that ABI's profile, so one row can be a different key or value per
ABI.  Rows whose originals or translations mention a segment the ABI does
not provide drop out of that ABI's view, and the ordinary (plain revision 0)
tables still answer whenever no usable system row does.  ``release`` writes
plain revision-0 MO files that downstream tools cannot tell apart from an
ordinary catalog, grouping ABIs so that every requested key keeps its
``lookup`` answer (including explicit empty translations and absent keys)
in the fewest files.
"""

import bisect
import gettext
import hashlib
import hmac
import io
import mmap
import os
import struct
import tempfile
from array import array
from collections import OrderedDict
from collections.abc import Mapping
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


# ---------------------------------------------------------------------------
# Fixed-length field media: grouped translation edits and crash-safe boot
#
# A field medium is one fixed-size medium exposing ``size`` and
# ``read_at(offset, n)``; maintenance additionally uses ``write_at`` and
# ``sync``.  Its image is a revision-0 GNU MO that passes Catalog.validate()
# but whose translation pool may contain gaps and overlapping spans.
#
# A group edit changes at most eight existing singular entries addressed by
# ``(key, context)`` (``context=None`` is the unqualified key).  Placement
# uses exactly the bytes the 28-byte header, every table, every original
# string (key pool, terminators included) and every *unchanged* translation
# occupy; the old spans of the entries being changed are available again.
# Each new translation plus its terminator must be one contiguous segment
# inside one free interval and the new segments must be pairwise disjoint.
#
# Crash protocol (write-ahead intent kept in the workdir):
#
#   1. All parameter checks, existence checks and placement are finished
#      before a single medium byte or workdir journal byte is committed.
#   2. One checksummed journal holding every complete new translation and
#      its planned descriptor is written and fsynced in the workdir.
#   3. New segments are written to the medium and synced; only then are the
#      changed value descriptors switched (8 bytes each) and synced again.
#   4. The journal is removed only after read-back verification.
#
# A process death therefore leaves either an untouched consistent medium
# (death before the journal is durable; a partial journal fails its
# checksum) or a complete journal describing the whole intended new group.
# ``open_field_catalog`` is strictly read-only: it binary-searches the
# untouched key table and overlays the journal's complete new bytes on the
# changed rows while serving every other row straight from the medium.  One
# opened object pins one group version, so answers never depend on lookup
# order.  ``recover_field_catalog`` replays the journal forward until the
# plain medium carries exactly that group, verifies and removes the
# journal; it is repeatable and the medium accepts further group edits.
# ---------------------------------------------------------------------------

FIELD_JOURNAL_NAME = "field-journal.bin"
FIELD_MAX_CHANGES = 8
FIELD_MAX_TRANSLATION = 1024 * 1024

_FIELD_JOURNAL_MAGIC = b"FLDFLDJ1"
_FIELD_JOURNAL_VERSION = 1
_FIELD_JOURNAL_DIGEST = 32
# <8s magic | B version | B order code | H reserved | I reserved
# | Q medium size | I count | I records | I keys offset | I values offset
# | Q reserved
_FIELD_JOURNAL_HEADER = struct.Struct("<8sBBHIQIIIIQ")


class _FieldJournalError(ValueError):
    pass


class _MediumReadSource:
    """Seekable file-like adapter over a medium that only has ``read_at``.

    ``Catalog`` drives sources through ``seek``/``read``; this adapter
    reassembles any benign short reads the medium returns.  It never calls
    ``write_at`` or ``sync``.
    """

    __slots__ = ("_medium", "_size", "_pos")

    def __init__(self, medium):
        self._medium = medium
        try:
            self._size = int(medium.size)
        except (TypeError, ValueError) as exc:
            raise InvalidCatalog("field medium size is not an integer") from exc
        if self._size < 0:
            raise InvalidCatalog("field medium size is negative")
        self._pos = 0

    @property
    def size(self):
        return self._size

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._pos = offset
        elif whence == os.SEEK_CUR:
            self._pos += offset
        else:
            self._pos = self._size + offset
        return self._pos

    def tell(self):
        return self._pos

    def read(self, length=-1):
        if length is None or length < 0:
            length = self._size - self._pos
        if length <= 0 or self._pos >= self._size:
            return b""
        length = min(length, self._size - self._pos)
        out = bytearray()
        pos = self._pos
        remaining = length
        while remaining > 0:
            chunk = self._medium.read_at(pos, remaining)
            if chunk is None:
                chunk = b""
            else:
                chunk = bytes(chunk)
            if not chunk:
                break
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            out.extend(chunk)
            pos += len(chunk)
            remaining -= len(chunk)
        self._pos = pos
        return bytes(out)


def _read_at_exact(medium, offset, length):
    """Read exactly ``length`` bytes via ``read_at``, reassembling shorts."""
    out = bytearray()
    pos = offset
    remaining = length
    while remaining > 0:
        chunk = medium.read_at(pos, remaining)
        if chunk is None:
            chunk = b""
        else:
            chunk = bytes(chunk)
        if not chunk:
            break
        if len(chunk) > remaining:
            chunk = chunk[:remaining]
        out.extend(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    if remaining:
        raise InvalidCatalog("short read from field medium")
    return bytes(out)


def _fsync_directory(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_durable_file(path, data):
    """Create/replace ``path`` with all bytes, flush and fsync it."""
    directory = os.path.dirname(os.path.abspath(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short journal write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_directory(directory)


def _remove_durable_file(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    _fsync_directory(os.path.dirname(os.path.abspath(path)))


def _normalize_changes(changes):
    """Validate the public ``changes`` mapping and return ordered targets.

    Returns a list of ``(qualified_key_bytes, new_translation_bytes)`` in
    mapping iteration order.  Every problem here is a plain ``ValueError``
    and happens before any medium or workdir mutation.
    """
    if not isinstance(changes, dict):
        raise ValueError("changes must be a dict keyed by (key, context)")
    if len(changes) > FIELD_MAX_CHANGES:
        raise ValueError("a field catalog group may contain at most 8 changes")
    normalized = []
    for coordinate, value in changes.items():
        if not isinstance(coordinate, tuple) or len(coordinate) != 2:
            raise ValueError("each change key must be a (key, context) tuple")
        key, context = coordinate
        if not isinstance(key, bytes) or b"\x00" in key or b"\x04" in key:
            raise ValueError(
                "change key must be bytes without NUL or EOT (0x04)")
        if context is not None and (
                not isinstance(context, bytes)
                or b"\x00" in context or b"\x04" in context):
            raise ValueError(
                "context must be None or bytes without NUL or EOT (0x04)")
        if isinstance(value, (bytes, bytearray, memoryview)):
            new_value = bytes(value)
        else:
            raise ValueError("new translation must be bytes")
        if len(new_value) > FIELD_MAX_TRANSLATION:
            raise ValueError(
                "new translation exceeds the 1 MiB per-entry limit")
        wanted = key if context is None else context + b"\x04" + key
        normalized.append((wanted, new_value))
    return normalized


def _encode_field_journal(*, order_code, medium_size, count, keys_off,
                          values_off, records):
    """Serialize the durable group journal (32-byte BLAKE2b prefix)."""
    body = bytearray(_FIELD_JOURNAL_HEADER.pack(
        _FIELD_JOURNAL_MAGIC, _FIELD_JOURNAL_VERSION, order_code,
        0, 0, medium_size, count, len(records), keys_off, values_off, 0))
    for rec in records:  # callers pass rows in ascending order
        body.extend(struct.pack("<II", rec["row"], len(rec["key"])))
        body.extend(rec["key"])
        body.extend(struct.pack("<IIII", rec["old_len"], rec["old_off"],
                                rec["new_len"], rec["new_off"]))
        body.extend(struct.pack("<I", len(rec["new_value"])))
        body.extend(rec["new_value"])
    digest = hashlib.blake2b(
        bytes(body), digest_size=_FIELD_JOURNAL_DIGEST).digest()
    return digest + bytes(body)


def _decode_field_journal(data, expected_medium_size):
    """Parse and authenticate a journal; raise ``_FieldJournalError``."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise _FieldJournalError("journal must be bytes")
    data = bytes(data)
    header_size = _FIELD_JOURNAL_HEADER.size
    if len(data) < _FIELD_JOURNAL_DIGEST + header_size:
        raise _FieldJournalError("journal is truncated")
    digest = data[:_FIELD_JOURNAL_DIGEST]
    body = data[_FIELD_JOURNAL_DIGEST:]
    expected_digest = hashlib.blake2b(
        body, digest_size=_FIELD_JOURNAL_DIGEST).digest()
    if not hmac.compare_digest(digest, expected_digest):
        raise _FieldJournalError("journal integrity check failed")
    try:
        (magic, version, order_code, _reserved_h, _reserved_i,
         medium_size, count, record_count, keys_off, values_off,
         _reserved_q) = _FIELD_JOURNAL_HEADER.unpack_from(body, 0)
    except struct.error as exc:
        raise _FieldJournalError("invalid journal header") from exc
    if magic != _FIELD_JOURNAL_MAGIC or version != _FIELD_JOURNAL_VERSION:
        raise _FieldJournalError("unknown journal format")
    if order_code not in (0, 1):
        raise _FieldJournalError("invalid journal byte order")
    if medium_size != expected_medium_size:
        raise _FieldJournalError("journal belongs to another medium")
    if count > MAX_CATALOG_ENTRIES or record_count > FIELD_MAX_CHANGES:
        raise _FieldJournalError("journal counts out of range")
    if keys_off <= 0 or values_off < keys_off:
        raise _FieldJournalError("journal table offsets invalid")

    pos = header_size
    records = []
    body_len = len(body)
    for _ in range(record_count):
        if pos + 8 > body_len:
            raise _FieldJournalError("journal record header truncated")
        row, key_len = struct.unpack_from("<II", body, pos)
        pos += 8
        if key_len > MAX_CATALOG_SIZE or pos + key_len > body_len:
            raise _FieldJournalError("journal key length invalid")
        key = bytes(body[pos:pos + key_len])
        pos += key_len
        if pos + 16 > body_len:
            raise _FieldJournalError("journal descriptor record truncated")
        old_len, old_off, new_len, new_off = struct.unpack_from(
            "<IIII", body, pos)
        pos += 16
        if pos + 4 > body_len:
            raise _FieldJournalError("journal value length truncated")
        (value_len,) = struct.unpack_from("<I", body, pos)
        pos += 4
        if value_len != new_len or value_len > FIELD_MAX_TRANSLATION:
            raise _FieldJournalError("journal translation length invalid")
        if pos + value_len > body_len:
            raise _FieldJournalError("journal translation truncated")
        new_value = bytes(body[pos:pos + value_len])
        pos += value_len
        if row >= count:
            raise _FieldJournalError("journal row out of range")
        records.append({
            "row": row,
            "key": key,
            "old_len": old_len,
            "old_off": old_off,
            "new_len": new_len,
            "new_off": new_off,
            "new_value": new_value,
        })
    if pos != body_len:
        raise _FieldJournalError("journal has trailing bytes")
    return {
        "order": "<" if order_code == 0 else ">",
        "order_code": order_code,
        "medium_size": medium_size,
        "count": count,
        "keys_off": keys_off,
        "values_off": values_off,
        "records": records,
    }


def _read_journal_if_valid(medium, workdir):
    """Return the parsed pending journal, or None when absent/unusable."""
    path = os.path.join(os.fspath(workdir), FIELD_JOURNAL_NAME)
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return None
    try:
        return _decode_field_journal(raw, int(medium.size))
    except (_FieldJournalError, struct.error, ValueError, IndexError):
        return None


def _find_entry_row(catalog, wanted):
    """Binary-search the ordered key table; return the row or -1."""
    low, high = 0, catalog.count
    while low < high:
        middle = (low + high) // 2
        actual = catalog.entry(catalog.keys, middle)
        if actual == wanted:
            return middle
        if actual < wanted:
            low = middle + 1
        else:
            high = middle
    return -1


def _build_plan(catalog, normalized):
    """Resolve every target to its row and current descriptor."""
    count = catalog.count
    value_table = (catalog.read(catalog.values, 8 * count)
                   if count else b"")
    records = []
    changed_rows = set()
    for wanted, new_value in normalized:
        row = _find_entry_row(catalog, wanted)
        if row < 0:
            raise ValueError(
                "field catalog change target does not exist: %r" % wanted)
        old_len, old_off = struct.unpack_from(
            catalog.order + "2I", value_table, 8 * row)
        records.append({
            "row": row,
            "key": wanted,
            "old_len": old_len,
            "old_off": old_off,
            "new_len": len(new_value),
            "new_off": 0,
            "new_value": new_value,
        })
        changed_rows.add(row)
    return records, changed_rows


def _free_intervals(catalog, changed_rows):
    """Return the free byte intervals per the field-edit availability rule.

    Occupied bytes are the header, all MO tables, every original key string
    (terminator included) and every translation whose row is not in the
    change group.  The old spans of changed rows are deliberately left out.
    """
    order = catalog.order
    count = catalog.count
    occupied = [(start, end) for start, end in catalog.tables]
    if count:
        key_table = catalog.read(catalog.keys, 8 * count)
        value_table = catalog.read(catalog.values, 8 * count)
    else:
        key_table = value_table = b""
    for index in range(count):
        key_len, key_off = struct.unpack_from(
            order + "2I", key_table, 8 * index)
        occupied.append((key_off, key_off + key_len + 1))
        if index not in changed_rows:
            val_len, val_off = struct.unpack_from(
                order + "2I", value_table, 8 * index)
            occupied.append((val_off, val_off + val_len + 1))

    occupied.sort()
    merged = []
    for start, end in occupied:
        if start < 0 or end > catalog.size:
            raise InvalidCatalog("MO descriptor range lies outside the medium")
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))

    gaps = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            gaps.append((cursor, start - cursor))
        if end > cursor:
            cursor = end
    if cursor < catalog.size:
        gaps.append((cursor, catalog.size - cursor))
    return gaps


def _pack_segments(sizes, gaps):
    """Exact bin packing of indivisible segments into contiguous gaps.

    Each segment must stay inside one gap; multiple segments may share a
    gap and are compacted from its start.  Returns offsets aligned with
    ``sizes``, or ``None`` when the whole group cannot be placed.  With at
    most eight items the depth-first search is exact and cheap.
    """
    count = len(sizes)
    if count == 0:
        return []
    minimum = min(sizes)
    bins = [(start, length) for start, length in gaps if length >= minimum]
    if sum(sizes) > sum(length for _start, length in bins):
        return None

    order = sorted(range(count), key=lambda index: (-sizes[index], index))
    used = [0] * len(bins)
    assignment = [-1] * count

    def search(depth):
        if depth == count:
            return True
        item = order[depth]
        size = sizes[item]
        remaining = sum(sizes[order[k]] for k in range(depth, count))
        free_capacity = sum(cap - used[b] for b, (_s, cap) in enumerate(bins))
        if remaining > free_capacity:
            return False
        tried_states = set()
        for bin_index, (_start, capacity) in enumerate(bins):
            # Bins with identical capacity and occupancy are interchangeable.
            state = (capacity, used[bin_index])
            if state in tried_states:
                continue
            tried_states.add(state)
            if used[bin_index] + size > capacity:
                continue
            used[bin_index] += size
            assignment[item] = bin_index
            if search(depth + 1):
                return True
            used[bin_index] -= size
            assignment[item] = -1
        return False

    if not search(0):
        return None

    # Compact each assigned gap from its start, placing larger segments first
    # (the DFS item order is descending size) so anchor placements such as an
    # in-place same-length replacement keep their original offset.
    offsets = [0] * count
    cursors = [start for start, _capacity in bins]
    for item in order:
        bin_index = assignment[item]
        offsets[item] = cursors[bin_index]
        cursors[bin_index] += sizes[item]
    return offsets


class FieldCatalog:
    """Consistent read-only view of a field medium plus its pending journal.

    Lookup has the same byte and exact-context contract as
    :class:`Catalog.lookup`.  Changed rows are answered from the journal's
    complete new bytes; every other row is resolved through the medium's
    intact key table and current value descriptors.  The version is fixed
    when the object is opened, so repeated or reordered lookups always see
    one consistent whole group.
    """

    __slots__ = ("_catalog", "_overlay")

    def __init__(self, catalog, overlay):
        self._catalog = catalog
        self._overlay = overlay

    def lookup(self, key, context=None):
        """Return raw translation bytes, ``b""`` for empty, ``None`` absent."""
        parts = (key,) if context is None else (context, key)
        if any(not isinstance(part, bytes)
               or b"\x00" in part or b"\x04" in part for part in parts):
            raise ValueError(
                "singular key and context must be unqualified bytes")
        wanted = b"\x04".join(parts)
        catalog = self._catalog
        low, high = 0, catalog.count
        while low < high:
            middle = (low + high) // 2
            actual = catalog.entry(catalog.keys, middle)
            if actual == wanted:
                override = self._overlay.get(middle)
                if override is not None:
                    return override
                return catalog.entry(catalog.values, middle)
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
        return None

    def close(self):
        """The medium belongs to the caller; nothing owned is released."""
        return None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False


def open_field_catalog(medium, workdir):
    """Open a read-only consistent view of a field medium.

    Never writes the medium or ``workdir``.  When a complete durable journal
    from an interrupted group edit is present and matches the medium
    geometry, the returned catalog serves that journal's whole new group;
    otherwise it serves the medium exactly as a plain :class:`Catalog`
    would.  A partial or corrupt journal is ignored and the untouched
    medium is served.
    """
    workdir = os.fspath(workdir)
    source = _MediumReadSource(medium)
    catalog = Catalog(source)

    overlay = {}
    journal_path = os.path.join(workdir, FIELD_JOURNAL_NAME)
    try:
        with open(journal_path, "rb") as handle:
            raw_journal = handle.read()
    except FileNotFoundError:
        raw_journal = None

    if raw_journal is not None:
        try:
            journal = _decode_field_journal(raw_journal, source.size)
            geometry_matches = (
                journal["order"] == catalog.order
                and journal["count"] == catalog.count
                and journal["keys_off"] == catalog.keys
                and journal["values_off"] == catalog.values)
        except (_FieldJournalError, struct.error, ValueError, IndexError):
            journal = None
            geometry_matches = False
        if journal is not None and geometry_matches:
            for record in journal["records"]:
                overlay[record["row"]] = record["new_value"]

    return FieldCatalog(catalog, overlay)


def _apply_field_journal(medium, workdir, journal):
    """Write a journal's whole group onto the medium and retire the journal.

    Idempotent: every segment and descriptor is rewritten in full, so a
    torn write left by power loss is repaired.  Payloads are synced before
    descriptors switch and everything is verified before the journal file
    is removed.
    """
    records = journal["records"]
    order = journal["order"]
    values_off = journal["values_off"]
    workdir = os.fspath(workdir)
    journal_path = os.path.join(workdir, FIELD_JOURNAL_NAME)

    for record in records:
        medium.write_at(record["new_off"],
                        record["new_value"] + b"\x00")
    medium.sync()

    for record in records:
        descriptor = struct.pack(
            order + "2I", record["new_len"], record["new_off"])
        medium.write_at(values_off + 8 * record["row"], descriptor)
    medium.sync()

    for record in records:
        expected_descriptor = struct.pack(
            order + "2I", record["new_len"], record["new_off"])
        actual_descriptor = _read_at_exact(
            medium, values_off + 8 * record["row"], 8)
        if actual_descriptor != expected_descriptor:
            raise InvalidCatalog("field change descriptor verification failed")
        expected_segment = record["new_value"] + b"\x00"
        actual_segment = _read_at_exact(
            medium, record["new_off"], len(expected_segment))
        if actual_segment != expected_segment:
            raise InvalidCatalog("field change translation verification failed")

    _remove_durable_file(journal_path)


def edit_field_catalog(medium, workdir, changes):
    """Apply one atomic-as-a-group edit to a fixed-length field medium.

    ``changes`` is a dict of at most eight ``(key, context)`` coordinates
    (``context=None`` for an unqualified key) to the complete new raw
    translation bytes.  Existing singular entries are replaced in place
    through new contiguous segments placed in available bytes; the medium
    size and every unrelated byte stay unchanged.

    Parameter/key/existence problems raise ``ValueError`` with the medium
    untouched; when the whole group cannot be placed the call raises
    ``BufferError`` and the medium is likewise preserved.  On success the
    medium is a valid revision-0 MO that ordinary :class:`Catalog` readers
    see with the complete new group.  If the process dies mid-edit,
    :func:`open_field_catalog` still presents one consistent whole group and
    :func:`recover_field_catalog` finishes the same transaction.
    """
    normalized = _normalize_changes(changes)
    workdir = os.fspath(workdir)
    os.makedirs(workdir, exist_ok=True)

    # A previous maintenance process may have died with a durable journal;
    # finish that intent first so planning starts from a consistent medium.
    pending = _read_journal_if_valid(medium, workdir)
    if pending is not None:
        _apply_field_journal(medium, workdir, pending)

    if not normalized:
        return open_field_catalog(medium, workdir)

    reader = Catalog(_MediumReadSource(medium))
    reader.validate()
    records, changed_rows = _build_plan(reader, normalized)

    gaps = _free_intervals(reader, changed_rows)
    segment_sizes = [len(record["new_value"]) + 1 for record in records]
    offsets = _pack_segments(segment_sizes, gaps)
    if offsets is None:
        raise BufferError(
            "the complete field change group does not fit in available bytes")
    for record, offset in zip(records, offsets):
        record["new_off"] = offset
    records.sort(key=lambda record: record["row"])

    journal = {
        "order": reader.order,
        "order_code": 0 if reader.order == "<" else 1,
        "medium_size": reader.size,
        "count": reader.count,
        "keys_off": reader.keys,
        "values_off": reader.values,
        "records": records,
    }
    journal_bytes = _encode_field_journal(
        order_code=journal["order_code"],
        medium_size=journal["medium_size"],
        count=journal["count"],
        keys_off=journal["keys_off"],
        values_off=journal["values_off"],
        records=journal["records"])
    _write_durable_file(
        os.path.join(workdir, FIELD_JOURNAL_NAME), journal_bytes)

    # The same replay path used by recovery commits the group and removes
    # the journal only after durable, verified medium writes.
    _apply_field_journal(medium, workdir, journal)
    return open_field_catalog(medium, workdir)


def recover_field_catalog(medium, workdir):
    """Converge a field medium after an interrupted maintenance call.

    If a durable journal exists, replay its complete group onto the medium
    (repairing any partial writes), sync, verify and retire the journal.
    The resulting plain medium reads exactly the group that a preceding
    read-only :func:`open_field_catalog` presented.  With no journal the call
    is a repeatable no-op beyond opening the current catalog.
    """
    workdir = os.fspath(workdir)
    journal_path = os.path.join(workdir, FIELD_JOURNAL_NAME)
    raw_journal = None
    try:
        with open(journal_path, "rb") as handle:
            raw_journal = handle.read()
    except FileNotFoundError:
        pass

    if raw_journal is not None:
        try:
            journal = _decode_field_journal(raw_journal, int(medium.size))
        except (_FieldJournalError, struct.error, ValueError, IndexError):
            # A journal that never authenticated can only predate any
            # medium write in this protocol; discard it and serve medium.
            journal = None
            try:
                _remove_durable_file(journal_path)
            except OSError:
                pass
        if journal is not None:
            _apply_field_journal(medium, workdir, journal)

    return open_field_catalog(medium, workdir)


# ---------------------------------------------------------------------------
# Plural catalogs with a fallback and lossless legacy-device export
#
# ``PluralCatalog(primary, fallback)`` serves count-dependent translations
# from two caller-owned seekable MO streams.  Plural entries are keyed by
# ``context EOT singular NUL plural`` (or ``singular NUL plural`` without a
# context) and their values hold the NUL-separated plural forms.  Each side
# is opened lazily: only the 28-byte header and the metadata row are read up
# front, and a side whose header or ``Plural-Forms`` rule is unusable is
# simply skipped, so one bad input never blocks the healthy one.  Lookups
# evaluate each side's own plural rule for the requested count and fall back
# per form: a missing row, an unreadable row, more forms than declared, a
# missing selected form or a non-UTF-8 selected form all defer to the other
# side.  Neither input is ever scanned whole, so a single lookup or export
# touches only a handful of small ranges.
#
# ``export_device`` answers whether a legacy terminal that knows exactly one
# plural rule can serve a context losslessly: only when every requested
# original pair has a translation for every legal count and no device form
# would have to carry two different byte strings does it atomically replace
# the destination with a standalone GNU MO holding exactly those entries
# plus the UTF-8 and device-rule metadata.
# ---------------------------------------------------------------------------

MAX_PLURAL_FORMS = 8
MAX_PLURAL_COUNT = 1000000000

_PLURAL_MAX_EXPRESSION = 384
_PLURAL_MAX_COMPARISONS = 24
_PLURAL_MAX_TERNARY_DEPTH = 4
_PLURAL_MAX_PAREN_DEPTH = 8
_PLURAL_MODULO_BASE = 600
_PLURAL_MAX_METADATA = 8192
_PLURAL_MAX_PART = 255
_PLURAL_WHITESPACE = " \t\r\n"
_PLURAL_TWO_CHAR_OPS = ("==", "!=", "<=", ">=", "&&", "||")
_PLURAL_RELATIONS = ("==", "!=", "<", "<=", ">", ">=")


def _tokenize_plural_expression(text):
    """Split a validated-ASCII plural rule into ``(kind, value)`` tokens."""
    tokens = []
    i = 0
    end = len(text)
    while i < end:
        ch = text[i]
        if ch in _PLURAL_WHITESPACE:
            i += 1
            continue
        if "0" <= ch <= "9":
            j = i + 1
            while j < end and "0" <= text[j] <= "9":
                j += 1
            tokens.append(("num", int(text[i:j])))
            i = j
            continue
        if ch == "n":
            tokens.append(("n", None))
            i += 1
            continue
        if text[i:i + 2] in _PLURAL_TWO_CHAR_OPS:
            tokens.append((text[i:i + 2], None))
            i += 2
            continue
        if ch in "%<>()?!:":
            tokens.append((ch, None))
            i += 1
            continue
        raise ValueError("invalid character %r in plural expression" % ch)
    tokens.append(("end", None))
    return tokens


class _PluralExpressionParser:
    """Recursive-descent parser for the restricted plural rule grammar.

    expression := number | condition '?' expression ':' expression
    condition  := conjunction ('||' conjunction)*
    conjunction:= unary ('&&' unary)*
    unary      := '(' condition ')' | '!(' condition ')' | comparison
    comparison := ('n' | 'n' '%' number) relop number
    """

    def __init__(self, text, nplurals):
        self.tokens = _tokenize_plural_expression(text)
        self.pos = 0
        self.nplurals = nplurals
        self.comparisons = 0
        self.constants = []     # constants compared against bare ``n``

    def peek(self):
        return self.tokens[self.pos][0]

    def advance(self):
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def expect(self, kind, what):
        if self.peek() != kind:
            raise ValueError("expected %s in plural expression" % what)
        self.advance()

    def parse(self):
        node = self.parse_expression(1)
        if self.peek() != "end":
            raise ValueError("trailing tokens in plural expression")
        return node

    def parse_expression(self, depth):
        if self.peek() == "num":
            value = self.advance()[1]
            if value >= self.nplurals:
                raise ValueError("plural form index outside declared range")
            return ("index", value)
        if depth > _PLURAL_MAX_TERNARY_DEPTH:
            raise ValueError("plural expression nests conditionals too deeply")
        condition = self.parse_condition(0)
        self.expect("?", "'?'")
        if_true = self.parse_expression(depth + 1)
        self.expect(":", "':'")
        if_false = self.parse_expression(depth + 1)
        return ("ternary", condition, if_true, if_false)

    def parse_condition(self, paren_depth):
        node = self.parse_conjunction(paren_depth)
        while self.peek() == "||":
            self.advance()
            node = ("or", node, self.parse_conjunction(paren_depth))
        return node

    def parse_conjunction(self, paren_depth):
        node = self.parse_unary(paren_depth)
        while self.peek() == "&&":
            self.advance()
            node = ("and", node, self.parse_unary(paren_depth))
        return node

    def parse_unary(self, paren_depth):
        kind = self.peek()
        if kind == "(" or kind == "!":
            if paren_depth + 1 > _PLURAL_MAX_PAREN_DEPTH:
                raise ValueError("plural condition parentheses nest too deeply")
            self.advance()
            if kind == "!":
                self.expect("(", "'(' after '!'")
            node = self.parse_condition(paren_depth + 1)
            self.expect(")", "')'")
            return ("not", node) if kind == "!" else node
        return self.parse_comparison()

    def parse_comparison(self):
        self.expect("n", "'n'")
        modulo = None
        if self.peek() == "%":
            self.advance()
            kind, modulo = self.advance()
            if kind != "num":
                raise ValueError("expected decimal modulo in plural expression")
            if modulo < 1 or _PLURAL_MODULO_BASE % modulo:
                raise ValueError("plural modulo must be a divisor of 600")
        if self.peek() not in _PLURAL_RELATIONS:
            raise ValueError("expected comparison in plural expression")
        op = self.advance()[0]
        kind, value = self.advance()
        if kind != "num":
            raise ValueError("expected decimal constant in plural expression")
        self.comparisons += 1
        if self.comparisons > _PLURAL_MAX_COMPARISONS:
            raise ValueError("too many comparisons in plural expression")
        if modulo is None:
            self.constants.append(value)
        return ("cmp", modulo, op, value)


def _compile_plural_node(node):
    if node[0] == "index":
        return str(node[1])
    _, condition, if_true, if_false = node
    return "(%s if %s else %s)" % (
        _compile_plural_node(if_true),
        _compile_plural_condition(condition),
        _compile_plural_node(if_false))


def _compile_plural_condition(node):
    tag = node[0]
    if tag == "cmp":
        _, modulo, op, value = node
        left = "n" if modulo is None else "(n%%%d)" % modulo
        return "(%s%s%d)" % (left, op, value)
    if tag == "and" or tag == "or":
        return "(%s %s %s)" % (_compile_plural_condition(node[1]), tag,
                               _compile_plural_condition(node[2]))
    _, inner = node
    return "(not %s)" % _compile_plural_condition(inner)


def _compile_plural_rule(expression, nplurals):
    """Validate rule text and return ``(select, bare-n constants)``.

    ``select(n)`` maps a count to a form index in ``range(nplurals)``.  The
    grammar, size and nesting limits are the restricted device grammar; any
    violation raises ``ValueError``.
    """
    if not isinstance(expression, str) or not expression.isascii():
        raise ValueError("plural expression must be ASCII text")
    if len(expression) > _PLURAL_MAX_EXPRESSION:
        raise ValueError("plural expression exceeds 384 bytes")
    if not 1 <= nplurals <= MAX_PLURAL_FORMS:
        raise ValueError("declared plural form count outside 1..8")
    parser = _PluralExpressionParser(expression, nplurals)
    node = parser.parse()
    source = _compile_plural_node(node)
    select = eval(  # the AST only ever yields ``n``, digits and operators
        compile("lambda n: %s" % source, "<plural-forms>", "eval"),
        {"__builtins__": {}}, {})
    return select, parser.constants


def _class_representatives(constants, limit=MAX_PLURAL_COUNT):
    """Counts hitting every (comparison region, mod-600 class) combination.

    A rule's outcome depends on ``n`` only through comparisons against bare
    ``n`` (which change truth value only at ``c-1``, ``c`` and ``c+1`` around
    each constant ``c``) and through ``n mod d`` with ``d`` dividing 600
    (which depends on ``n mod 600`` alone).  Walking every critical point
    plus 600 consecutive counts inside each gap therefore visits every
    distinct classification any of the rules can produce on
    ``[0, limit]``.
    """
    points = set()
    for constant in constants:
        for value in (constant - 1, constant, constant + 1):
            if 0 <= value <= limit:
                points.add(value)
    representatives = set(points)
    intervals = []
    previous = -1
    for point in sorted(points):
        if previous + 1 <= point - 1:
            intervals.append((previous + 1, point - 1))
        previous = point
    if previous + 1 <= limit:
        intervals.append((previous + 1, limit))
    for low, high in intervals:
        stop = min(low + _PLURAL_MODULO_BASE, high + 1)
        representatives.update(range(low, stop))
    return sorted(representatives)


class _SeekableReader:
    """Seekable adapter reassembling positive short reads from a stream."""

    __slots__ = ("_source",)

    def __init__(self, source):
        self._source = source

    def seek(self, offset, whence=os.SEEK_SET):
        return self._source.seek(offset, whence)

    def read(self, length=-1):
        if length is None or length < 0:
            chunks = []
            while True:
                chunk = self._source.read(1 << 20)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)
        out = bytearray()
        while len(out) < length:
            chunk = self._source.read(length - len(out))
            if not chunk:
                break
            if len(chunk) > length - len(out):
                chunk = chunk[:length - len(out)]
            out.extend(chunk)
        return bytes(out)


def _metadata_declares_utf8(content_type):
    for part in content_type.split(";"):
        name, sep, value = part.partition("=")
        if sep and name.strip().lower() == "charset":
            return value.strip().strip('"').lower() == "utf-8"
    return False


def _parse_plural_metadata(metadata):
    """Compile the ``Plural-Forms`` rule from decoded MO metadata."""
    headers = {}
    for line in metadata.split("\n"):
        name, colon, value = line.partition(":")
        if colon:
            headers.setdefault(name.strip().lower(), value.strip())
    if not _metadata_declares_utf8(headers.get("content-type", "")):
        raise InvalidCatalog("MO metadata does not declare UTF-8")
    forms = headers.get("plural-forms")
    if forms is None:
        raise InvalidCatalog("MO metadata declares no Plural-Forms")
    nplurals = None
    expression = None
    for segment in forms.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        name, sep, value = segment.partition("=")
        name = name.strip().lower()
        if name == "nplurals":
            value = value.strip()
            if not sep or not value.isascii() or not value.isdigit():
                raise InvalidCatalog("invalid nplurals in Plural-Forms")
            nplurals = int(value)
        elif name == "plural":
            if not sep:
                raise InvalidCatalog("invalid plural in Plural-Forms")
            expression = value.strip()
    if nplurals is None or expression is None:
        raise InvalidCatalog("incomplete Plural-Forms metadata")
    select, constants = _compile_plural_rule(expression, nplurals)
    return nplurals, select, constants


class _PluralSide:
    """One lazily opened MO input together with its own plural rule."""

    __slots__ = ("catalog", "nplurals", "select", "constants")

    def __init__(self, source):
        catalog = Catalog(_SeekableReader(source))
        if catalog.size > MAX_CATALOG_SIZE:
            raise InvalidCatalog("MO exceeds 24 MiB")
        if catalog.count > MAX_CATALOG_ENTRIES:
            raise InvalidCatalog("MO entry count exceeds 180032")
        if catalog.count == 0:
            raise InvalidCatalog("MO has no metadata row")
        if catalog.entry(catalog.keys, 0) != b"":
            raise InvalidCatalog("MO has no metadata row")
        length, _offset = struct.unpack(
            catalog.order + "2I", catalog.read(catalog.values, 8))
        if length > _PLURAL_MAX_METADATA:
            raise InvalidCatalog("MO metadata exceeds 8 KiB")
        metadata = catalog.entry(catalog.values, 0).decode("utf-8")
        self.catalog = catalog
        self.nplurals, self.select, self.constants = \
            _parse_plural_metadata(metadata)


def _side_row_forms(side, wanted):
    """NUL-split forms of the row, or ``None`` when the row is unusable.

    A missing row, a row that cannot be read in full and a row carrying
    more forms than the side declares are all unusable; the caller then
    defers to the other side.  No failure state is cached, so one bad row
    never blocks healthy rows on the same object.
    """
    catalog = side.catalog
    low, high = 0, catalog.count
    try:
        while low < high:
            middle = (low + high) // 2
            actual = catalog.entry(catalog.keys, middle)
            if actual == wanted:
                value = catalog.entry(catalog.values, middle)
                forms = value.split(b"\x00")
                if len(forms) > side.nplurals:
                    return None
                return forms
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
    except (InvalidCatalog, OSError):
        return None
    return None


def _pick_form(forms, index, utf8_cache):
    """Selected form bytes, or ``None`` when missing or not valid UTF-8.

    Only the selected form is inspected: a broken sibling form elsewhere in
    the row never blocks the healthy forms.
    """
    if forms is None or index >= len(forms):
        return None
    form = forms[index]
    valid = utf8_cache.get(index)
    if valid is None:
        try:
            form.decode("utf-8")
            valid = True
        except UnicodeDecodeError:
            valid = False
        utf8_cache[index] = valid
    return form if valid else None


def _check_plural_count(n):
    if isinstance(n, bool) or not isinstance(n, int):
        raise ValueError("count must be an integer")
    if not 0 <= n <= MAX_PLURAL_COUNT:
        raise ValueError("count outside 0..1000000000")
    return n


def _check_plural_part(value, name):
    if not isinstance(value, bytes) or not value:
        raise ValueError("%s must be non-empty bytes" % name)
    if len(value) > _PLURAL_MAX_PART:
        raise ValueError("%s exceeds 255 bytes" % name)
    if b"\x00" in value or b"\x04" in value:
        raise ValueError("%s must not contain NUL or EOT" % name)
    try:
        value.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("%s must be valid UTF-8" % name)
    return value


def _check_plural_keys(keys):
    if not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= 16:
        raise ValueError("keys must hold 1..16 original pairs")
    pairs = []
    singulars = set()
    for item in keys:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("each key must be a (singular, plural) pair")
        singular = _check_plural_part(item[0], "singular")
        plural = _check_plural_part(item[1], "plural")
        if singular in singulars:
            raise ValueError("singular originals must differ within a context")
        singulars.add(singular)
        pairs.append((singular, plural))
    return pairs


def _check_plural_expression_text(expression):
    if isinstance(expression, (bytes, bytearray)):
        try:
            expression = bytes(expression).decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("device plural rule must be ASCII text")
    if not isinstance(expression, str):
        raise ValueError("device plural rule must be text")
    return expression.strip()


def _build_mo_image(entries):
    """Canonical little-endian revision-0 MO from (key, value) byte pairs."""
    entries = sorted(entries)
    count = len(entries)
    keys_off = 28
    values_off = keys_off + 8 * count
    pool_off = values_off + 8 * count
    tables = bytearray()
    pool = bytearray()
    for column in (0, 1):
        for entry in entries:
            text = entry[column]
            tables.extend(struct.pack("<2I", len(text), pool_off + len(pool)))
            pool.extend(text)
            pool.append(0)
    header = struct.pack("<7I", 0x950412DE, 0, count, keys_off, values_off,
                         0, 0)
    return header + bytes(tables) + bytes(pool)


def _device_metadata(nplurals, expression):
    return (b"Content-Type: text/plain; charset=UTF-8\n"
            b"Plural-Forms: nplurals=" + str(nplurals).encode("ascii") +
            b"; plural=" + expression.encode("ascii") + b";\n")


def _check_device_rule_readable(nplurals, expression, select, representatives):
    """Require the device rule to survive ``gettext.GNUTranslations``.

    The composed ``Plural-Forms`` header must parse under Python 3.11
    gettext and classify every representative count exactly as the
    validated device grammar does, otherwise the exported catalog could
    not reproduce the device rule.
    """
    metadata = _device_metadata(nplurals, expression)
    try:
        reader = gettext.GNUTranslations(
            io.BytesIO(_build_mo_image([(b"", metadata)])))
        gettext_select = reader.plural
        for n in representatives:
            if gettext_select(n) != select(n):
                raise ValueError(
                    "device rule classifies counts differently under gettext")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(
            "device rule is not readable by GNUTranslations") from exc


def _replace_file(dest, data):
    """Atomically replace the path ``dest`` with ``data``."""
    directory = os.path.dirname(os.path.abspath(os.fspath(dest)))
    fd, temporary = tempfile.mkstemp(prefix=".plural-device-", dir=directory)
    try:
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(data)
        os.replace(temporary, dest)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class PluralCatalog:
    """Count-dependent lookups across a primary and a fallback MO catalog.

    Both inputs are caller-owned seekable binary streams (positive short
    reads are reassembled) holding revision-0 GNU MO catalogs of at most
    24 MiB and 180032 strictly sorted entries.  A side whose header,
    metadata or ``Plural-Forms`` rule is unusable is skipped entirely, so
    one bad input never makes the healthy side's forms unqueryable.
    """

    def __init__(self, primary, fallback):
        self._primary = self._open(primary)
        self._fallback = self._open(fallback)

    @staticmethod
    def _open(source):
        try:
            return _PluralSide(source)
        except (OSError, ValueError):
            return None

    def lookup(self, singular, plural, n, context=None):
        """Translation for ``n`` items, ``b""`` for empty, ``None`` absent.

        Each available side selects the form with its own rule for the same
        count and is searched with the exact context and original pair
        (``context EOT singular NUL plural``).  The primary is tried first;
        a missing or unusable row, a missing selected form or a non-UTF-8
        selected form defers to the fallback.  An explicit empty form is
        ``b""``; ``None`` means neither side could serve the count.
        """
        _check_plural_count(n)
        singular = _check_plural_part(singular, "singular")
        plural = _check_plural_part(plural, "plural")
        original = singular + b"\x00" + plural
        if context is not None:
            context = _check_plural_part(context, "context")
            wanted = context + b"\x04" + original
        else:
            wanted = original
        for side in (self._primary, self._fallback):
            if side is None:
                continue
            result = _pick_form(_side_row_forms(side, wanted),
                                side.select(n), {})
            if result is not None:
                return result
        return None

    def export_device(self, context, keys, nplurals, expression, dest):
        """Deliver a standalone GNU MO for a single-rule legacy terminal.

        ``keys`` holds 1..16 ``(singular, plural)`` pairs whose singulars
        differ within ``context``; ``nplurals`` and ``expression`` describe
        the device's only plural rule, which must satisfy the restricted
        grammar and be readable as a Python 3.11 ``gettext.GNUTranslations``
        ``Plural-Forms`` header.  The export replaces ``dest`` and returns
        ``True`` only when every pair has a translation for every legal
        count and every two counts the device maps to the same form yield
        identical translation bytes.  Declared device forms no legal count
        uses are kept as empty translations.  On any gap or conflict the
        destination is left byte-identical and ``False`` is returned;
        invalid call arguments raise ``ValueError``.
        """
        context = _check_plural_part(context, "context")
        pairs = _check_plural_keys(keys)
        if isinstance(nplurals, bool) or not isinstance(nplurals, int) \
                or not 1 <= nplurals <= MAX_PLURAL_FORMS:
            raise ValueError("nplurals must be an integer in 1..8")
        expression = _check_plural_expression_text(expression)
        select, device_constants = _compile_plural_rule(expression, nplurals)
        device_reps = _class_representatives(device_constants)
        _check_device_rule_readable(nplurals, expression, select, device_reps)
        if not isinstance(dest, (str, os.PathLike)):
            raise ValueError("dest must be a filesystem path")

        constants = list(device_constants)
        for side in (self._primary, self._fallback):
            if side is not None:
                constants.extend(side.constants)
        marks = set()
        for n in _class_representatives(constants):
            marks.add((
                select(n),
                self._primary.select(n) if self._primary is not None else None,
                self._fallback.select(n)
                if self._fallback is not None else None,
            ))

        rows = []
        for singular, plural in pairs:
            wanted = context + b"\x04" + singular + b"\x00" + plural
            primary_forms = _side_row_forms(self._primary, wanted) \
                if self._primary is not None else None
            fallback_forms = _side_row_forms(self._fallback, wanted) \
                if self._fallback is not None else None
            primary_utf8, fallback_utf8 = {}, {}
            delivered = {}
            for device_index, primary_index, fallback_index in marks:
                value = None
                if primary_index is not None:
                    value = _pick_form(primary_forms, primary_index,
                                       primary_utf8)
                if value is None and fallback_index is not None:
                    value = _pick_form(fallback_forms, fallback_index,
                                       fallback_utf8)
                if value is None:
                    return False
                previous = delivered.setdefault(device_index, value)
                if previous != value:
                    return False
            forms = [delivered.get(index, b"") for index in range(nplurals)]
            rows.append((wanted, b"\x00".join(forms)))

        image = _build_mo_image(
            [(b"", _device_metadata(nplurals, expression))] + rows)
        Catalog(io.BytesIO(image)).validate()
        _replace_file(dest, image)
        return True


# ---------------------------------------------------------------------------
# ABI catalogs: GNU MO minor revision 1 (system dependent strings)
# ---------------------------------------------------------------------------

_MAX_ABI_NAME = 32            # characters of an ABI name
_MAX_SEGMENT_NAME = 31        # bytes of a sysdep segment name
_MAX_REPLACEMENT = 32         # bytes of a replacement
_MAX_ABI_PROFILES = 8
_MAX_PROFILE_REPLACEMENTS = 64
_MAX_SYSDEP_STRINGS = 256
_MAX_SYSDEP_SEGMENTS = 64
_MAX_SYSDEP_REFS = 16
_MAX_REQUEST_PART = 255
_MAX_RELEASE_ABIS = 8
_MAX_RELEASE_FILES = 8
_MAX_RELEASE_KEYS = 16
_SYSDEP_END = 0xFFFFFFFF
_POOL_BLOCK = 4 * 1024
_POOL_CACHE_BLOCKS = 128
_MISS = object()
_AMBIGUOUS = object()


class _AmbiguousKey(InvalidCatalog):
    """Two usable system rows expand to one key with different values."""


def _check_abi_name(name):
    if not isinstance(name, str):
        raise ValueError("ABI name must be text")
    if not 1 <= len(name) <= _MAX_ABI_NAME:
        raise ValueError("ABI name must be 1..32 characters")
    if "\x00" in name or "\x04" in name:
        raise ValueError("ABI name must not contain NUL or EOT")
    return name


def _check_ascii_token(value, name, limit):
    if not isinstance(value, bytes):
        raise ValueError("%s must be bytes" % name)
    if not 1 <= len(value) <= limit:
        raise ValueError("%s must be 1..%d bytes" % (name, limit))
    if b"\x00" in value or b"\x04" in value:
        raise ValueError("%s must not contain NUL or EOT" % name)
    if any(byte >= 0x80 for byte in value):
        raise ValueError("%s must be ASCII" % name)
    return value


def _check_abi_profiles(profiles):
    if not isinstance(profiles, Mapping):
        raise ValueError("profiles must be a mapping")
    if not 1 <= len(profiles) <= _MAX_ABI_PROFILES:
        raise ValueError("profiles must hold 1..8 ABIs")
    checked = {}
    for name, replacements in profiles.items():
        _check_abi_name(name)
        if not isinstance(replacements, Mapping):
            raise ValueError("each profile must be a mapping")
        if len(replacements) > _MAX_PROFILE_REPLACEMENTS:
            raise ValueError("profile holds more than 64 replacements")
        table = {}
        for segment, value in replacements.items():
            _check_ascii_token(segment, "segment name", _MAX_SEGMENT_NAME)
            _check_ascii_token(value, "segment replacement", _MAX_REPLACEMENT)
            table[segment] = value
        checked[name] = table
    return checked


def _check_request_part(value, name):
    if not isinstance(value, bytes):
        raise ValueError("%s must be bytes" % name)
    if len(value) > _MAX_REQUEST_PART:
        raise ValueError("%s exceeds 255 bytes" % name)
    if b"\x00" in value or b"\x04" in value:
        raise ValueError("%s must not contain NUL or EOT" % name)
    return value


class _SysdepSegment:
    __slots__ = ("name", "offset", "length")

    def __init__(self, name, offset, length):
        self.name = name
        self.offset = offset
        self.length = length


class _SysdepString:
    """One sysdep row side: static pieces plus segment references."""

    __slots__ = ("base", "pieces", "refs")

    def __init__(self, base, pieces, refs):
        self.base = base              # offset of the static bytes on the stream
        self.pieces = pieces          # list[int]: static piece sizes
        self.refs = refs              # list[int] | None for one plain piece


class AbiCatalog:
    """Look up singular revisions of a GNU MO per target ABI.

    ``source`` is a caller-owned seekable binary stream.  ``read(n)`` is only
    called with positive ``n`` and may return fewer bytes than requested;
    ``seek`` and ``tell`` are used, the stream is never closed.  Both byte
    orders of revision 0 and revision 0.1 (minor revision 1, system
    dependent strings) are accepted.  ``profiles`` maps 1..8 ABI names to
    dictionaries replacing the system dependent segment names that GNU
    tools leave for the runtime ABI to fill in.
    """

    def __init__(self, source, profiles):
        self._source = source
        self._profiles = _check_abi_profiles(profiles)
        self._pos = None
        try:
            self._size = source.seek(0, os.SEEK_END)
        except (OSError, AttributeError) as exc:
            raise InvalidCatalog("MO stream cannot seek") from exc
        if not isinstance(self._size, int) or self._size < 0:
            raise InvalidCatalog("MO stream reports a bad size")
        if self._size > MAX_CATALOG_SIZE:
            raise InvalidCatalog("MO exceeds 24 MiB")
        if self._size < 28:
            raise InvalidCatalog("MO is shorter than its header")
        header = self._read(0, 28)
        magic = header[:4]
        if magic == b"\xde\x12\x04\x95":
            self.order = "<"
        elif magic == b"\x95\x04\x12\xde":
            self.order = ">"
        else:
            raise InvalidCatalog("unknown MO magic")
        (_, revision, self.count, self._keys, self._values,
         self._hash_count, self._hash_offset) = struct.unpack(
            self.order + "7I", header)
        self._major = revision >> 16
        self._minor = revision & 0xFFFF
        if self._major not in (0, 1) or self._minor not in (0, 1) \
                or (self._major == 1 and self._minor == 0):
            raise InvalidCatalog("only MO revision 0 or 0.1 is supported")
        if self.count > MAX_CATALOG_ENTRIES:
            raise InvalidCatalog("MO entry count exceeds 180032")
        self._tables = []
        self._check_tables(48 if self._minor >= 1 else 28)
        self._segments = []
        self._sysdep_pairs = []
        self._sysdep_lookup = {}
        if self._minor >= 1:
            self._read_sysdep_layout()
        self._meta = _MISS
        self._meta_row = None
        self._plain_cache = {}
        self._system_cache = {}
        self._expand_cache = {}
        self._piece_cache = {}
        self._pool_cache = {}
        self._pool_order = []

    # -- low level ----------------------------------------------------------

    def _read_cached(self, offset, length):
        """Block cached read; shared spans are fetched at most once."""
        if length == 0:
            return b""
        if offset + length > self._size:
            raise InvalidCatalog("MO range exceeds file size")
        if length <= 256:
            return self._read(offset, length)
        first = offset // _POOL_BLOCK
        last = (offset + length - 1) // _POOL_BLOCK
        blocks = []
        for number in range(first, last + 1):
            block = self._pool_cache.get(number)
            if block is None:
                start = number * _POOL_BLOCK
                size = min(_POOL_BLOCK, self._size - start)
                block = self._read(start, size)
                self._pool_cache[number] = block
                self._pool_order.append(number)
                if len(self._pool_order) > _POOL_CACHE_BLOCKS:
                    old = self._pool_order.pop(0)
                    self._pool_cache.pop(old, None)
            blocks.append(block)
        joined = b"".join(blocks)
        start = offset - first * _POOL_BLOCK
        return joined[start:start + length]

    def _read(self, offset, length):
        if offset < 0 or length < 0:
            raise InvalidCatalog("negative MO range")
        if offset + length > self._size:
            raise InvalidCatalog("MO range exceeds file size")
        if self._pos != offset:
            try:
                self._source.seek(offset)
            except (OSError, AttributeError) as exc:
                raise InvalidCatalog("MO stream cannot seek") from exc
            self._pos = offset
        out = bytearray()
        while len(out) < length:
            chunk = self._source.read(length - len(out))
            if not chunk:
                raise InvalidCatalog("short MO read")
            if len(chunk) > length - len(out):
                chunk = chunk[:length - len(out)]
            out.extend(chunk)
        self._pos = offset + length
        return bytes(out)

    def _check_tables(self, header_end):
        tables = [(0, header_end)]
        for offset, length in (
                (self._keys, 8 * self.count),
                (self._values, 8 * self.count),
                (self._hash_offset, 4 * self._hash_count)):
            if length:
                if offset + length > self._size:
                    raise InvalidCatalog("MO range exceeds file size")
                tables.append((offset, offset + length))
        self._add_tables(tables)

    def _add_tables(self, tables):
        tables = sorted(tables)
        for (_, end), (start, _) in zip(tables, tables[1:]):
            if end > start:
                raise InvalidCatalog("overlapping MO tables")
        self._tables = tables

    def _read_descriptor(self, table, index):
        if not 0 <= index < self.count:
            raise InvalidCatalog("string index out of range")
        length, offset = struct.unpack(
            self.order + "2I", self._read(table + 8 * index, 8))
        return length, offset

    def _check_string_span(self, offset, length):
        if length > 1024 * 1024:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        end = offset + length + 1
        if offset < 0 or end > self._size:
            raise InvalidCatalog("MO entry exceeds file size")
        for start, table_end in self._tables:
            if offset < table_end and start < end:
                raise InvalidCatalog("MO entry overlaps a table")

    def _plain_entry(self, table, index):
        length, offset = self._read_descriptor(table, index)
        self._check_string_span(offset, length)
        data = self._read_cached(offset, length + 1)
        if data[-1] != 0:
            raise InvalidCatalog("MO entry has no terminator")
        return data[:-1]

    # -- system dependent tables -------------------------------------------

    def _read_sysdep_layout(self):
        extra = self._read(28, 20)
        (self._n_segments, self._segments_offset,
         self._n_sysdep_strings, self._orig_sysdep_offset,
         self._trans_sysdep_offset) = struct.unpack(self.order + "5I", extra)
        if self._n_segments > _MAX_SYSDEP_SEGMENTS:
            raise InvalidCatalog("too many sysdep segments")
        if self._n_sysdep_strings > _MAX_SYSDEP_STRINGS:
            raise InvalidCatalog("too many sysdep strings")
        tables = list(self._tables)
        for offset, length in (
                (self._segments_offset, 8 * self._n_segments),
                (self._orig_sysdep_offset, 4 * self._n_sysdep_strings),
                (self._trans_sysdep_offset, 4 * self._n_sysdep_strings)):
            if length:
                if offset + length > self._size:
                    raise InvalidCatalog("MO range exceeds file size")
                tables.append((offset, offset + length))
        self._add_tables(tables)
        for index in range(self._n_segments):
            length, offset = struct.unpack(
                self.order + "2I",
                self._read(self._segments_offset + 8 * index, 8))
            if length < 1 or length > 1024 * 1024:
                raise InvalidCatalog("sysdep segment name is out of range")
            end = offset + length
            if end > self._size:
                raise InvalidCatalog("MO range exceeds file size")
            for start, table_end in self._tables:
                if offset < table_end and start < end:
                    raise InvalidCatalog("sysdep segment overlaps a table")
            data = self._read(offset, length)
            if data[-1] != 0:
                raise InvalidCatalog("sysdep segment has no terminator")
            name = data[:-1]
            if b"\x00" in name:
                raise InvalidCatalog("sysdep segment name has embedded NUL")
            # Any name a profile cannot spell simply never matches, so the
            # row stays unusable for every ABI instead of killing the file.
            self._segments.append(_SysdepSegment(name, offset, length))
        orig_table = self._read(
            self._orig_sysdep_offset, 4 * self._n_sysdep_strings) \
            if self._n_sysdep_strings else b""
        trans_table = self._read(
            self._trans_sysdep_offset, 4 * self._n_sysdep_strings) \
            if self._n_sysdep_strings else b""
        orig_offsets = struct.unpack(
            self.order + "%dI" % self._n_sysdep_strings, orig_table) \
            if self._n_sysdep_strings else ()
        trans_offsets = struct.unpack(
            self.order + "%dI" % self._n_sysdep_strings, trans_table) \
            if self._n_sysdep_strings else ()
        for index in range(self._n_sysdep_strings):
            orig = self._read_sysdep_string(orig_offsets[index])
            trans = self._read_sysdep_string(trans_offsets[index])
            self._sysdep_pairs.append((orig, trans))

    def _read_sysdep_string(self, offset):
        """Parse one ``struct sysdep_string`` into static sizes and refs."""
        head = self._read(offset, 4)
        (string_offset,) = struct.unpack(self.order + "I", head)
        pieces = []
        refs = []
        pos = offset + 4
        static_pos = string_offset
        for _ in range(_MAX_SYSDEP_REFS + 1):
            pair = self._read(pos, 8)
            segsize, sysdepref = struct.unpack(self.order + "2I", pair)
            pos += 8
            if segsize > 1024 * 1024:
                raise InvalidCatalog("MO entry exceeds 1 MiB")
            if static_pos + segsize > self._size:
                raise InvalidCatalog("MO range exceeds file size")
            if segsize:
                for start, table_end in self._tables:
                    if static_pos < table_end and start < static_pos + segsize:
                        raise InvalidCatalog(
                            "sysdep string overlaps a table")
            pieces.append(segsize)
            static_pos += segsize
            if sysdepref == _SYSDEP_END:
                if not segsize or self._read(static_pos - 1, 1) != b"\x00":
                    raise InvalidCatalog(
                        "last sysdep static segment has no terminator")
                pieces[-1] -= 1
                if sum(pieces) > 1024 * 1024:
                    raise InvalidCatalog("MO entry exceeds 1 MiB")
                return _SysdepString(string_offset, pieces, refs)
            if sysdepref >= self._n_segments:
                raise InvalidCatalog("sysdep reference out of range")
            refs.append(sysdepref)
        raise InvalidCatalog("too many sysdep references")

    # -- metadata -----------------------------------------------------------

    def _load_metadata(self):
        if self._meta is not _MISS:
            return
        self._meta = None
        if not self.count:
            return
        first = self._plain_entry(self._keys, 0)
        if first != b"":
            return
        self._meta = self._plain_entry(self._values, 0)
        self._meta_row = 0

    # -- expansion ----------------------------------------------------------

    def _expanded(self, string, abi):
        """Resolve a sysdep string for ``abi`` or return ``None``."""
        key = (id(string), abi)
        cached = self._expand_cache.get(key, _MISS)
        if cached is not _MISS:
            return cached
        result = self._expand_uncached(string, abi)
        self._expand_cache[key] = result
        return result

    def _string_pieces(self, string):
        """Static pieces of ``string``, fetched once per row side."""
        cached = self._piece_cache.get(id(string))
        if cached is not None:
            return cached
        pieces = []
        base = string.base
        for size in string.pieces:
            pieces.append(self._read_cached(base, size) if size else b"")
            base += size
        pieces = tuple(pieces)
        self._piece_cache[id(string)] = pieces
        return pieces

    def _expand_uncached(self, string, abi):
        table = self._profiles[abi]
        pieces = self._string_pieces(string)
        if not string.refs:
            result = pieces[0]
        else:
            parts = []
            for index, ref in enumerate(string.refs):
                parts.append(pieces[index])
                value = table.get(self._segments[ref].name)
                if value is None:
                    return None
                parts.append(value)
            parts.append(pieces[-1])
            result = b"".join(parts)
        if len(result) > 1024 * 1024:
            raise InvalidCatalog("MO entry exceeds 1 MiB")
        return result

    # -- lookup -------------------------------------------------------------

    def lookup(self, abi, key, context=None):
        """Expanded translation for ``abi``; ``b""`` empty, ``None`` absent."""
        if not isinstance(abi, str) or abi not in self._profiles:
            raise ValueError("unknown ABI")
        _check_request_part(key, "key")
        if not key:
            raise ValueError("empty key is reserved for metadata")
        if context is not None:
            _check_request_part(context, "context")
            if not context:
                raise ValueError("context must be non-empty")
        wanted = key if context is None else context + b"\x04" + key
        system = self._find_system(abi, wanted)
        if system is not None:
            return system
        return self._find_plain(wanted)

    def _find_plain(self, wanted):
        hit = self._plain_cache.get(wanted, _MISS)
        if hit is not _MISS:
            return hit
        low, high = 0, self.count
        while low < high:
            middle = (low + high) // 2
            actual = self._plain_entry(self._keys, middle)
            if actual == wanted:
                value = self._plain_entry(self._values, middle)
                self._plain_cache[wanted] = value
                return value
            if actual < wanted:
                low = middle + 1
            else:
                high = middle
        self._plain_cache[wanted] = None
        return None

    def _find_system(self, abi, wanted):
        """Expanded sysdep value for ``abi``; ambiguous rows raise."""
        cached = self._system_cache.get((abi, wanted), _MISS)
        if cached is not _MISS:
            if cached is _AMBIGUOUS:
                raise _AmbiguousKey(
                    "ambiguous sysdep translation for this ABI and key")
            return cached
        index = self._sysdep_lookup.get(abi)
        if index is None:
            index = self._build_sysdep_index(abi)
        rows = index.get(wanted)
        if not rows:
            self._system_cache[(abi, wanted)] = None
            return None
        value = None
        have = False
        for _, trans in rows:
            candidate = self._expanded(trans, abi)
            if candidate is None:
                continue
            if not have:
                value, have = candidate, True
            elif candidate != value:
                self._system_cache[(abi, wanted)] = _AMBIGUOUS
                raise _AmbiguousKey(
                    "ambiguous sysdep translation for this ABI and key")
        if not have:
            self._system_cache[(abi, wanted)] = None
            return None
        self._system_cache[(abi, wanted)] = value
        return value

    def _build_sysdep_index(self, abi):
        """Map expanded original keys to the rows usable for ``abi``.

        Only the original sides are expanded here.  A row whose translation
        mentions a segment the ABI does not provide is unusable and dropped;
        translation bytes are read only when a key actually matches.
        """
        table = self._profiles[abi]
        index = {}
        for pair in self._sysdep_pairs:
            orig, trans = pair
            expanded = self._expanded(orig, abi)
            if expanded is None:
                continue
            if any(self._segments[ref].name not in table
                   for ref in trans.refs):
                continue
            index.setdefault(expanded, []).append(pair)
        self._sysdep_lookup[abi] = index
        return index

    def release(self, requests, max_files, dest):
        """Deliver revision-0 MO files that a legacy ``Catalog`` can read."""
        normalized = self._check_release_requests(requests)
        if isinstance(max_files, bool) or not isinstance(max_files, int):
            raise ValueError("max_files must be an integer")
        if not 1 <= max_files <= _MAX_RELEASE_FILES:
            raise ValueError("max_files must be in 1..8")
        if not isinstance(dest, (str, os.PathLike)):
            raise ValueError("dest must be a filesystem path")
        dest = os.fspath(dest)
        if os.path.exists(dest):
            raise ValueError("dest already exists")
        answers = self._resolve_requests(normalized)
        if answers is None:
            return None
        abis = list(normalized)
        groups = self._group_abis(abis, normalized, answers)
        if groups is None or len(groups) > max_files:
            return None
        contents = [self._release_rows(group, normalized, answers)
                    for group in groups]
        try:
            os.mkdir(dest)
        except FileExistsError as exc:
            raise ValueError("dest already exists") from exc
        except OSError as exc:
            raise ValueError("cannot create destination directory") from exc
        names = {}
        try:
            for group, rows in zip(groups, contents):
                base = "abi-%s.mo" % "-".join(
                    _slug(abi) for abi in group)[:80]
                name = base
                suffix = 1
                while name in names.values():
                    suffix += 1
                    name = "%s-%d.mo" % (base[:-3], suffix)
                data = _build_mo_image(rows)
                with open(os.path.join(dest, name), "wb") as handle:
                    handle.write(data)
                for abi in group:
                    names[abi] = name
        except BaseException:
            for name in set(names.values()):
                try:
                    os.unlink(os.path.join(dest, name))
                except OSError:
                    pass
            try:
                os.rmdir(dest)
            except OSError:
                pass
            raise
        return {abi: names[abi] for abi in abis}

    # -- release helpers ----------------------------------------------------

    def _check_release_requests(self, requests):
        if not isinstance(requests, Mapping):
            raise ValueError("requests must be a mapping")
        if not 1 <= len(requests) <= _MAX_RELEASE_ABIS:
            raise ValueError("requests must hold 1..8 ABIs")
        normalized = {}
        for abi, pairs in requests.items():
            if not isinstance(abi, str) or abi not in self._profiles:
                raise ValueError("unknown ABI")
            if isinstance(pairs, (str, bytes, bytearray, Mapping)):
                raise ValueError("each ABI must provide 1..16 keys")
            try:
                listed = list(pairs)
            except TypeError:
                raise ValueError("each ABI must provide 1..16 keys")
            if not 1 <= len(listed) <= _MAX_RELEASE_KEYS:
                raise ValueError("each ABI must provide 1..16 keys")
            seen = set()
            keys = []
            for item in listed:
                if not isinstance(item, (list, tuple)) or len(item) != 2:
                    raise ValueError("each request is a (key, context) pair")
                key = item[0]
                context = item[1]
                _check_request_part(key, "key")
                if not key:
                    raise ValueError("empty key is reserved for metadata")
                if context is not None:
                    _check_request_part(context, "context")
                    if not context:
                        raise ValueError("context must be non-empty")
                if (key, context) in seen:
                    raise ValueError("duplicate requested key")
                seen.add((key, context))
                keys.append((key, context))
            normalized[abi] = keys
        return normalized

    def _resolve_requests(self, normalized):
        answers = {}
        for abi, keys in normalized.items():
            table = {}
            for key, context in keys:
                try:
                    table[(key, context)] = self.lookup(abi, key, context)
                except _AmbiguousKey:
                    return None
            answers[abi] = table
        return answers

    def _group_abis(self, abis, normalized, answers):
        """Partition ABIs into the fewest files that preserve every answer."""
        conflict = {}
        for left_index, left in enumerate(abis):
            for right in abis[left_index + 1:]:
                conflict[(left, right)] = conflict[(right, left)] = \
                    self._abi_conflict(left, right, normalized, answers)
        n = len(abis)
        for size in range(1, n + 1):
            for assignment in _partitions(n, size):
                groups = [[] for _ in range(size)]
                for index, group_index in enumerate(assignment):
                    groups[group_index].append(abis[index])
                ok = True
                for group in groups:
                    for i, left in enumerate(group):
                        for right in group[i + 1:]:
                            if conflict[(left, right)]:
                                ok = False
                                break
                        if not ok:
                            break
                    if not ok:
                        break
                if ok:
                    return groups
        return None

    def _abi_conflict(self, left, right, normalized, answers):
        shared = set(normalized[left]) & set(normalized[right])
        for key in shared:
            if answers[left][key] != answers[right][key]:
                return True
        return False

    def _release_rows(self, group, normalized, answers):
        wanted = {}
        for abi in group:
            for key, context in normalized[abi]:
                wanted.setdefault((key, context), answers[abi][(key, context)])
        self._load_metadata()
        rows = []
        if self._meta_row is not None:
            rows.append((b"", self._meta))
        for (key, context), value in wanted.items():
            if value is None:
                continue        # absence is preserved by omitting the row
            encoded = key if context is None else context + b"\x04" + key
            rows.append((encoded, value))
        return rows


def _slug(abi):
    ascii_name = abi.encode("ascii", "replace").decode("ascii")
    cleaned = "".join(ch if ch.isalnum() and ch.isascii() else "_"
                      for ch in ascii_name)
    return cleaned[:16].strip("_") or "abi"


def _partitions(n, size):
    """Yield restricted growth strings of length ``n`` using ``size`` blocks."""
    if size > n:
        return
    labels = [0] * n

    def walk(index, used):
        if index == n:
            if used == size:
                yield list(labels)
            return
        if n - index < size - used:
            return
        for label in range(min(used + 1, size)):
            labels[index] = label
            yield from walk(index + 1, max(used, label + 1))

    yield from walk(0, 0)
