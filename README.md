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

