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

## Fixed-length field media: grouped edits and crash-safe boot

`edit_field_catalog(medium, workdir, changes)` changes up to eight existing
singular entries in one group on a fixed-length medium, and
`open_field_catalog(medium, workdir)` gives the independent read-only boot
view; `recover_field_catalog(medium, workdir)` converges a medium left by a
dead maintenance process.

```python
from catalog import (
    edit_field_catalog, open_field_catalog, recover_field_catalog, Catalog)

# medium exposes size, read_at(offset, n); maintenance media also provide
# write_at(offset, data) and sync().  workdir is the medium's dedicated,
# initially empty maintenance directory.
changes = {
    (b"Archive", b"menu"): b"new menu translation",
    (b"paused", None): b"",                       # context=None -> unqualified
    (b"bulk000001", None): new_bytes,             # at most 8 items, <= 1 MiB each
}
edit_field_catalog(medium, workdir, changes)      # success -> plain Catalog sees all new words

boot = open_field_catalog(read_only_medium, workdir)  # never writes medium or workdir
boot.lookup(b"Archive", b"menu")                   # same bytes/context rules as Catalog
recover_field_catalog(medium, workdir)            # replay an interrupted group; repeatable
```

The starting image is a revision-0 MO (either byte order, at most 24 MiB and
180032 lines) that passes `Catalog.validate()`; its translation pool may have
gaps or overlapping spans, and the three coordinates above must name existing
entries. `changes` is a dict of at most eight `(key, context)` tuples to the
complete new raw translation bytes. Parameter, key-shape or missing-target
problems raise `ValueError` before any medium byte changes; when the whole
group cannot be placed in the bytes left free by the header, tables, all
original strings and the *unchanged* translations (string spans include
their terminators; the changed entries' old spans are available again), the
call raises `BufferError` and the medium is preserved. Each new translation
plus its NUL occupies one contiguous segment inside a free interval and the
segments are pairwise disjoint; placement is an exact small bin-packing
search, so a group that fits is always placed. The medium length never
changes and only the changed value descriptors and free bytes are written.

Crash consistency is a write-ahead intent journal in `workdir`
(`field-journal.bin`, checksummed, fsynced before the first medium write)
holding every complete new translation and its planned descriptor. New
segments are written and synced before the changed 8-byte descriptors switch
and are synced again; the journal is removed only after read-back
verification. A process death leaves either an untouched consistent medium
or a complete journal for the whole intended group. `open_field_catalog`
binary-searches the intact key table and overlays the journal's new bytes on
the changed rows while serving all other rows from the medium, so one opened
object always answers with one consistent whole group (old or new)
independent of lookup order, and performs no writes. `recover_field_catalog`
idempotently rewrites the journal's segments and descriptors (repairing
torn writes), verifies, syncs and removes the journal; the plain medium then
reads exactly the group the boot view returned, recovery can be repeated and
the medium accepts further group edits. A successful `edit_field_catalog`
retires the journal, so a later `open_field_catalog` reads the committed
medium directly and returned edits stay visible across reopen.

## Plural catalogs with fallback and device export

`PluralCatalog(primary, fallback)` serves count-dependent translations from
two caller-owned seekable MO streams. Plural entries are keyed by
`context EOT singular NUL plural` (or `singular NUL plural` without a
context) — the shape a plain `Catalog.lookup` by the singular alone cannot
find — and their values hold the NUL-separated plural forms. Each side
declares its own `Plural-Forms` rule in its metadata.

```python
from catalog import PluralCatalog

pc = PluralCatalog(primary_stream, fallback_stream)   # streams stay the caller's
pc.lookup(b"item", b"items", 3, b"menu")              # bytes, b"" for empty, None absent
pc.export_device(b"menu", [(b"item", b"items")], 2,
                 "n==1 ? 0 : 1", "device.mo")         # True only when lossless
```

Both inputs are revision-0 GNU MO catalogs in either byte order, at most
24 MiB and 180032 strictly sorted entries, with UTF-8 metadata; positive
short reads are reassembled. Only the header and metadata row are read up
front, and a side whose header or `Plural-Forms` rule is unusable is skipped
entirely, so one bad input never blocks the healthy one. The rule grammar is
the restricted device grammar: an expression is a form number or
`condition ? expression : expression`; conditions combine parentheses,
`!(...)`, `&&`, `||` and comparisons of `n` or `n % d` (with `d` a positive
divisor of 600) against non-negative decimal integers using
`== != < <= > >=`. Rules are capped at 1–8 forms, 384 ASCII bytes, 24
comparisons, 4 conditional levels and 8 parenthesis levels, and every form
number must fit the declared count.

`lookup(singular, plural, n, context=None)` takes a count `n` in
0..1000000000 and non-empty UTF-8 originals/context of at most 255 bytes
each (no NUL or EOT; violations raise `ValueError`). Each available side
selects the form with its own rule for the same count and is searched with
the exact context and original pair; the primary is tried first. A missing
row, a row that cannot be read in full, more forms than declared, a missing
selected form or a non-UTF-8 selected form all defer to the fallback, while
a broken sibling form in the same row never blocks the healthy forms. An
explicit empty form is `b""`; `None` means neither side could serve the
count. No failure is cached, so one bad row or input never makes the
remaining healthy forms unqueryable, and `Catalog.lookup` keeps its
singular/context behavior for non-plural entries.

`export_device(context, keys, nplurals, expression, dest)` answers whether a
legacy terminal that knows exactly one plural rule can serve a context
losslessly. `keys` holds 1–16 `(singular, plural)` pairs whose singulars
differ within the context; the device rule must satisfy the grammar above
and be readable as a Python 3.11 `gettext.GNUTranslations` `Plural-Forms`
header. The destination path is replaced and `True` returned only when every
pair has a translation for every legal count and every two counts the device
maps to the same form yield identical translation bytes. The product is a
standalone GNU MO holding exactly those entries plus the UTF-8 and
device-rule metadata — including declared device forms no legal count uses,
kept as empty translations, and trailing explicit empty forms that still
read back as empty strings — so `GNUTranslations` alone reproduces the
results per the device rule. Missing translations or a conflicting device
form return `False` and leave the destination byte-identical; invalid call
arguments raise `ValueError`.

Neither input is ever scanned whole: one lookup or export (including object
construction) reads only the header, the metadata rows and the
O(log entries) probe ranges of the rows it touches — well under 64 KiB in
the ~8200-row / 12 MiB acceptance geometry, where an export also finishes
far within its 3-second budget in a standalone Python 3.11 process.







## ABI catalogs: revision 0.1 system dependent strings

When `msgfmt` writes a catalog without `--no-redundancy`, entries that carry
`<inttypes.h>` format directives are stored as minor-revision-1 *system
dependent strings*: the row holds the bytes around each directive plus a
reference into a segment table, and the reader substitutes the replacement
text its target ABI uses. Plain revision-0 readers reject that minor
revision. `AbiCatalog` reads both revisions and answers per target ABI.

```python
from catalog import AbiCatalog, InvalidCatalog

cat = AbiCatalog(source, {
    "arm64":  {b"PRIu32": b"u",  b"PRIu64": b"lu"},
    "x86_64": {b"PRIu32": b"lu", b"PRIu64": b"llu"},
})
cat.lookup("arm64", b"processed-u")       # bytes, b"" for empty, None absent
cat.lookup("arm64", b"processed-lu")      # expands with arm64's replacements
cat.lookup("x86_64", b"processed-lu")
names = cat.release(
    {"arm64": [(b"processed-u", None)], "x86_64": [(b"processed-lu", None)]},
    2, "out")                              # {abi: basename} or None
```

`source` is a caller-owned seekable binary stream: `read(n)` is only called
with positive `n`, may return fewer bytes than requested, and is never
closed. Revisions 0 and 0.1 in either byte order are accepted up to 24 MiB
and 180032 plain rows; a revision-0.1 file additionally holds at most 256
system dependent rows, 64 segment names and 16 segment references per row
side. Plain originals are strictly sorted as in `Catalog`. Malformed
extended tables, sysdep descriptors, segment references or terminators raise
`InvalidCatalog` while the object is built; ordinary rows are checked when a
lookup reaches them.

`profiles` maps 1..8 ABI names (1..32 characters, no NUL or EOT) to at most
64 segment substitutions each: 1..31-byte ASCII segment names to 1..32-byte
ASCII replacements, neither containing NUL or EOT. `lookup(abi, key,
context=None)` takes byte keys and exact non-empty contexts of at most 255
bytes with no NUL or EOT; the empty key is reserved for metadata. A usable
system row whose expansion matches the requested bytes and context wins over
a plain row with the same key. A row that mentions a segment its ABI's
profile does not provide is unusable for that ABI, so the plain table answers
instead. Several usable system rows that expand to the same key merge when
their translations agree; if they disagree only that ABI and key raise
`InvalidCatalog`, while other keys and ABIs stay queryable. An explicit empty
translation is `b""`, an absent key `None`, and an unknown ABI or bad request
`ValueError`.

`release(requests, max_files, dest)` writes new revision-0 catalogs that
unmodified `Catalog` and libc readers accept. `requests` maps 1..8 known ABIs
to 1..16 distinct `(key, context)` pairs; `max_files` is 1..8; `dest` must not
exist yet. ABIs are assigned to as few independent files as possible, each
ABI to exactly one file, so that a `lookup` of every requested key on the
released file returns the same result as on the `AbiCatalog` — including
explicit empty translations and absent keys. ABIs may ask for different keys.
A file holds only the requested keys that have a translation plus the original
metadata row. ABIs that disagree on a shared key, or where one needs a key the
other needs absent, cannot share a file. The return value maps every ABI to
its file's base name. When a requested key is ambiguous for an ABI or the
minimum file count exceeds `max_files`, `None` is returned and `dest` is not
created; malformed arguments raise `ValueError`.

Construction reads only the header, the extended tables and the segment
names, plus the metadata row when `release` needs it. The first lookup for an
ABI expands that ABI's system originals into an index, so later lookups do
not scan the file; translation bytes are read only for matching rows and
shared spans are fetched once even when several entries reuse them. In the
acceptance geometry (about 8200 plain rows, 240 system rows and 12 MiB of
unrelated translations) a constructor plus a two-file `release` reads well
under 512 KiB even from a stream that returns 997 bytes at a time.
