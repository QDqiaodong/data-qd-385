# GNU MO catalog reader

`Catalog` reads a seekable revision-0 GNU MO file in either byte order. `lookup()` uses the ordered original-string table to find the exact singular key or context-qualified key, and returns raw translation bytes. An empty translation is `b""` and an absent key is `None`. The reader bounds descriptors, terminators and entry size, and skips the optional hash table. Its API does not select plural forms. Use `validate()` once for untrusted files to check ordering and every descriptor before lookup. Keep the underlying file unchanged across calls and use one reader per concurrent caller.

Python 3.11, standard library only. `sample.py` generates an original synthetic catalog.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

In both byte orders the demo prints `menu/Archive = 移入档案`, matching Python's gettext reader. It distinguishes an empty translation from an absent key and rejects a truncated file.

## LiveCatalog

`LiveCatalog(workdir)` accepts a complete GNU MO catalog from a forward-only
response body and serves version-pinned batches.

```python
from catalog import LiveCatalog, InvalidCatalog

live = LiveCatalog(workdir)          # workdir is an exclusive workspace
live.publish(response_body)          # reads current position to EOF
batch = live.open_batch()            # pins the version now in effect
batch.lookup(b"Archive", b"menu")    # bytes, b"" for empty, None for absent
batch.close()                        # idempotent; lookup afterwards raises
```

`publish(source)` reads `source` from its current position to EOF; the caller
closes `source`. `read(n)` is only called with positive `n`, may return fewer
bytes than requested, and signals EOF with an empty result — no seeking is
needed. Both byte orders of revision 0 are accepted, up to 24 MiB and 180032
entries. The candidate must pass the same checks as `Catalog.validate()`;
malformed, truncated or oversized input raises `InvalidCatalog`, while an
`OSError` raised while reading propagates to the caller. A rejected candidate
changes nothing: the current version and every open batch stay queryable and
another candidate can be submitted immediately.

A batch captures the version in effect when `open_batch()` runs; opening one
before the first successful publish raises `LookupError`. Lookups follow the
same byte-string and exact-context rules as `Catalog.lookup()`. While a new
revision is being published, existing batches keep serving their pinned
version and freshly opened batches serve the current version; after the new
revision goes live, older batches remain on the version they captured. The
current version and up to two history versions can be held at once and closed
in any order.

All retained files live inside `workdir`. Unchanged entry text and identical
table blocks are content-addressed and shared between versions, and history is
reclaimed as soon as its last batch closes; once only the current version
remains it is repacked so retention matches a standalone publish. Rejected
candidates leave no files behind.

## Delta catalogs

`build_delta(base, target, dest)` produces a compact, random-readable delta
between two complete revision-0 GNU MO files using the publisher's fixed
layout: 28-byte header, then the original-string table, the translation table,
the original pool and the translation pool, each pool packed tightly in
table order with NUL-terminated items; hash count and hash offset are zero and
there are no gaps or trailing bytes. Both byte orders, up to 24 MiB and
180032 entries are accepted; input that violates this profile or
`Catalog.validate()` raises `InvalidCatalog`. `base`/`target`/`dest` accept
paths, bytes or caller-owned binary file objects (caller streams are never
closed); the delta bytes are also returned. The delta is at most 32 MiB.

```python
from catalog import build_delta, DeltaCatalog, InvalidCatalog

build_delta(base_mo, target_mo, delta_sink)   # path or binary writable
patch = RemotePatch(delta_bytes)             # .size and read_at(offset, n)
dc = DeltaCatalog(base_mo, patch)            # the same base the publisher used
dc.lookup(b"Archive", b"menu")               # new revision semantics
dc.lookup(b"removed")                        # None for deleted entries
dc.lookup(b"emptied")                        # b"" for an empty translation
dc.materialize(out)                          # byte-identical target MO
```

`DeltaCatalog.lookup` keeps the exact byte-string and context contract of
`Catalog.lookup` and answers from the new revision. The delta is a small
indexed plan (`target_count` fixed-width plan words plus fixed-size locator
records and only the key/value bytes not inherited from `base`), so a lookup
fetches only O(log entries) small random ranges from the patch and the base;
`read_at` may short-read and the reader reassembles ranges. If a needed range
cannot be delivered or the reached format is invalid, the lookup raises
`InvalidCatalog`; no lookup state is cached, so other keys stay queryable and
the failed key can be retried after the transport recovers. `materialize(dest)`
streams a standalone MO that is byte-for-byte the publisher's `target` and
passes `Catalog.validate()` and gettext. `DeltaCatalog` optionally owns and
closes a base opened from a path via `close()` or the context manager
protocol; file objects supplied by the caller remain theirs.

## Sealed archive recovery

When the structural pages at the start of an MO are unreadable, `Catalog` can
no longer open the catalog even though later translation pages survive.
`seal_archive(source)` snapshots a complete, healthy revision-0 MO (the same
fixed layout and limits as `build_delta`, original keys at most 255 bytes and
an optional `b""` metadata row of at most 4 KiB including its terminator) into
a trusted index and returns its bytes. The index stores the original keys,
each translation's location and an integrity credential for every 4 KiB page
of the value pool, but never a translation or a reversible encoding of one;
the whole index is itself authenticated by a BLAKE2b digest. The source
stream belongs to the caller and is never closed.

```python
from catalog import ArchiveRecovery, seal_archive

index = seal_archive(open("catalog.mo", "rb"))   # bytes, kept offline
recovery = ArchiveRecovery(index, [copy_a, copy_b])
recovery.inspect(b"menu")          # {unqualified key: value, b"": ..., None}
recovery.export(b"menu", "out.mo") # True only when the context is whole
```

`ArchiveRecovery(index, copies)` takes two read-only copies of the exact
sealed image, each exposing `size` and `read_at(offset, n)` with normal
positive short reads allowed. Media faults are aligned to 4 KiB pages from
the start of the file: a bad page raises `OSError` or ends early inside the
page and is treated as missing. A page is trusted only when a copy returns
the complete bytes whose credential the index sealed, so a silently altered
page is rejected and, when the other copy is intact, healed. A jointly
missing page makes every translation covering it unrecoverable.

`inspect(context)` returns a dict of all original keys in that non-empty
context with the context prefix removed. Values are the recovered raw
translation bytes, an explicit empty translation is `b""`, a known but
unrecoverable value is `None`, and keys absent from the archive never appear;
an unknown context yields `{}`. A context is capped at 1024 entries and 160
KiB of translation bytes including terminators; exceeding either raises
`ValueError`.

`export(context, dest)` returns `True` and writes a standalone, independently
readable MO in the sealed image's byte order, containing only that context's
qualified keys plus the original global metadata row (omitted when the
archive had none), only when every context translation and the metadata are
recoverable. Any gap, damaged metadata or unknown context returns `False` and
leaves an existing destination path untouched.



