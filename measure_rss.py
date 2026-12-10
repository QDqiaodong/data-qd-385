"""Clean RSS measurement: fixtures pre-exist on disk, never built in-process."""

import os
import resource
import sys

start_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024

sys.path.insert(0, "/workspace/project")
from catalog import LiveCatalog  # noqa: E402


class FileBody:
    def __init__(self, path):
        self._fd = os.open(path, os.O_RDONLY)

    def read(self, n):
        return os.read(self._fd, min(n, 1 << 16))

    def close(self):
        os.close(self._fd)


def rss_now():
    return int(open("/proc/self/statm").read().split()[1]) * \
        os.sysconf("SC_PAGE_SIZE")


def main():
    fixture_dir, workdir = sys.argv[1], sys.argv[2]
    post_import = rss_now()
    live = LiveCatalog(workdir)
    batches = []
    for version in range(3):
        body = FileBody(os.path.join(fixture_dir, f"{version}.mo"))
        live.publish(body)
        body.close()
        batches.append(live.open_batch())
    words = (b"alpha", b"bravo", b"charlie")
    for index, batch in enumerate(batches):
        assert batch.lookup(b"term", b"context") == words[index]
        assert batch.lookup(f"msg{123456:06d}".encode()) == b"v123456"
        assert len(batch.lookup(b"bulk00")) == 880 * 1024
    end_rss = rss_now()
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    print(f"start={start_rss/1048576:.2f}MiB post_import={post_import/1048576:.2f}")
    print(f"current_end={end_rss/1048576:.2f}MiB peak={peak/1048576:.2f}MiB")
    print(f"peak delta over pre-import = {(peak-start_rss)/1048576:.2f} MiB")
    print(f"current delta over post-import = {(end_rss-post_import)/1048576:.2f} MiB")
    for batch in batches:
        batch.close()
    return peak - start_rss


if __name__ == "__main__":
    delta = main()
    sys.exit(0 if delta <= 16 * 1024 * 1024 else 1)
