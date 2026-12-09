# GNU MO catalog reader

`Catalog` reads a seekable revision-0 GNU MO file in either byte order. `lookup()` uses the ordered original-string table to find the exact singular key or context-qualified key, and returns raw translation bytes. An empty translation is `b""` and an absent key is `None`. The reader bounds descriptors, terminators and entry size, and skips the optional hash table. Its API does not select plural forms. Use `validate()` once for untrusted files to check ordering and every descriptor before lookup. Keep the underlying file unchanged across calls and use one reader per concurrent caller.

Python 3.11, standard library only. `sample.py` generates an original synthetic catalog.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

In both byte orders the demo prints `menu/Archive = 移入档案`, matching Python's gettext reader. It distinguishes an empty translation from an absent key and rejects a truncated file.
