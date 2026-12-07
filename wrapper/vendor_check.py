"""Check vendor/ against vendor/MANIFEST.sha256 (R-2): every listed file present with the listed sha256, and no
file that the manifest does not list (Python's own __pycache__ directories aside)."""
import hashlib
import os

MANIFEST = "MANIFEST.sha256"


def check(vendor_dir):
    """Returns a list of problems (empty = vendor/ is exactly what the manifest lists)."""
    problems = []
    listed = {}
    with open(os.path.join(vendor_dir, MANIFEST), encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line:
                continue
            digest, sep, rel = line.partition("  ")
            if not sep or len(digest) != 64 or rel in listed:
                problems.append("manifest line %d is malformed" % n)
                continue
            listed[rel] = digest
    for rel, digest in sorted(listed.items()):
        p = os.path.join(vendor_dir, *rel.split("/"))
        if os.path.islink(p) or not os.path.isfile(p):
            problems.append("missing: %s" % rel)
            continue
        with open(p, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != digest:
                problems.append("sha256 differs: %s" % rel)
    for d, dirs, names in os.walk(vendor_dir):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for name in names:
            rel = os.path.relpath(os.path.join(d, name), vendor_dir).replace(os.sep, "/")
            if rel != MANIFEST and rel not in listed:
                problems.append("not in manifest: %s" % rel)
    return problems
