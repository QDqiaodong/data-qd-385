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


