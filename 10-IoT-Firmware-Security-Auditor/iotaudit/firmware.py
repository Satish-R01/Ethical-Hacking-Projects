"""Read an extracted firmware tree (plain files in a folder). Nothing is executed."""
import os


class Firmware:
    def __init__(self, root):
        if not os.path.isdir(root):
            raise ValueError("not a folder: %s" % root)
        self.root = root
        self.name = os.path.basename(os.path.normpath(root))
        self.files = {}
        for d, _, fs in os.walk(root):
            for fn in fs:
                p = os.path.join(d, fn)
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                try:
                    with open(p, encoding="utf-8", errors="replace") as f:
                        self.files[rel] = f.read(200000)
                except OSError:
                    continue

    def get(self, rel, default=""):
        return self.files.get(rel, default)

    def glob(self, prefix=None, suffix=None):
        return sorted(r for r in self.files if (prefix is None or r.startswith(prefix)) and (suffix is None or r.endswith(suffix)))


def version_tuple(v):
    out = []
    for p in v.split("."):
        digits = "".join(c for c in p if c.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)
