"""Name search over every decrypted table in RPF9_TOC_DIR, giving explorer paths (archive/.../member).

A nested archive is the member whose offset is the base of another cached table of the same archive,
so paths are built without reading the archives themselves.
"""
import os

from rpf9_fs import TOC_DIR

TABLE_SUFFIX = '.toc.bin'


def table_bases(archive_name):
    folder = os.path.join(TOC_DIR, archive_name)
    if not os.path.isdir(folder):
        return []
    return sorted(int(f[:-len(TABLE_SUFFIX)], 16) for f in os.listdir(folder) if f.endswith(TABLE_SUFFIX))


class SearchIndex:
    """[(path, entry)] of every member of every cached table of the archives a Browser knows."""

    def __init__(self, browser, progress=None):
        self.rows = []
        self.named = None
        names = sorted(browser.paths)
        for i, archive_name in enumerate(names):
            if progress:
                progress(i, len(names), archive_name)
            self.rows += self.archive_rows(browser, archive_name)

    @staticmethod
    def archive_rows(browser, archive_name):
        bases = table_bases(archive_name)
        if not bases:
            return []
        archive = browser.archive(archive_name)
        known = set(bases)
        tables = {base: archive.table(base) for base in bases}
        parent = {}                                  # nested base -> (table base, label)
        for base, entries in tables.items():
            for entry in entries:
                if entry.offset in known and entry.offset != base:
                    parent[entry.offset] = (base, browser.names.label(entry))

        def prefix(base, depth=0):
            if base == 0 or base not in parent or depth > 64:
                return archive_name
            above, label = parent[base]
            return prefix(above, depth + 1) + '/' + label

        rows = []
        for base, entries in tables.items():
            head = prefix(base)
            rows += [(head + '/' + browser.names.label(entry), entry) for entry in entries]
        return rows

    def by_name(self, name_hash, version):
        """[(archive, entry)] of the members with this entry name hash and resource version (names repeat)."""
        if self.named is None:
            named = {}
            for path, entry in self.rows:
                named.setdefault((entry.name_hash, entry.resource_version), []).append((path.split('/', 1)[0], entry))
            self.named = named
        return self.named.get((name_hash, version), [])

    def find(self, text, limit):
        """Paths containing text (case-insensitive), at most limit."""
        needle = text.lower()
        out = []
        for path, entry in self.rows:
            if needle in path.lower():
                out.append((path, entry))
                if len(out) >= limit:
                    break
        return out
