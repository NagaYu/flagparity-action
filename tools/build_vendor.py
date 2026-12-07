"""Build action/vendor/ (BUSINESS-PHASE1-DESIGN.md §1.3, R-2). Development tool: runs only inside the
FlagParity project folder, never in the Action at run time.

  python3 -I action/tools/build_vendor.py --stage publish/stage --manifest publish/EXPORT_MANIFEST.json \
      --pyyaml-site /path/to/site-packages

What it does (and refuses to do):
  1. Detector v1.0: copies flagparity/** and vectors/fidelity.json from the staged export, after checking that
     every staged file listed for those paths matches publish/EXPORT_MANIFEST.json (path, size, sha256). That
     manifest is the one checked against the public v1.0 tarball in DECISIONS.md P4-2. Any mismatch -> abort.
  2. PyYAML (MIT): copies the pure-Python yaml/*.py files and the licence file of an installed PyYAML 6.0.3
     wheel, after checking each against the wheel's RECORD (sha256). The C extension (_yaml*.so) and the
     top-level _yaml shim are not copied; yaml/__init__.py then sets __with_libyaml__ = False by itself.
  3. Writes vendor/MANIFEST.sha256 ("<sha256>  <path relative to vendor/>", sorted by path).
It never edits the source tree it copies from.
"""
import base64
import csv
import hashlib
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(HERE)
VENDOR = os.path.join(ACTION, "vendor")
PYYAML_VERSION = "6.0.3"


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def arg(argv, name):
    if name not in argv:
        sys.exit("missing %s" % name)
    return argv[argv.index(name) + 1]


def detector_files(stage, manifest):
    with open(manifest, encoding="utf-8") as fh:
        m = json.load(fh)
    want = [f for f in m["files"] if f["path"].startswith("flagparity/") or f["path"] == "vectors/fidelity.json"]
    if not want:
        sys.exit("manifest lists no detector files")
    for f in want:
        p = os.path.join(stage, f["path"])
        if os.path.getsize(p) != f["bytes"] or sha256(p) != f["sha256"]:
            sys.exit("staged file differs from EXPORT_MANIFEST.json: %s" % f["path"])
    # nothing under stage/flagparity that the manifest does not list (pycache aside)
    listed = {f["path"] for f in want}
    for d, dirs, names in os.walk(os.path.join(stage, "flagparity")):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), stage).replace(os.sep, "/")
            if rel not in listed:
                sys.exit("staged file not in EXPORT_MANIFEST.json: %s" % rel)
    return [(os.path.join(stage, f["path"]), f["path"]) for f in want]


def pyyaml_files(site):
    info = os.path.join(site, "pyyaml-%s.dist-info" % PYYAML_VERSION)
    record = {}
    with open(os.path.join(info, "RECORD"), newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if len(row) >= 2 and row[1].startswith("sha256="):
                record[row[0]] = row[1][len("sha256="):]
    out = []
    for rel in sorted(record):
        if rel.startswith("yaml/") and rel.endswith(".py"):
            out.append((rel, "yaml/" + rel[len("yaml/"):]))
    lic = "pyyaml-%s.dist-info/licenses/LICENSE" % PYYAML_VERSION
    out.append((lic, "yaml/LICENSE"))
    checked = []
    for rel, dest in out:
        src = os.path.join(site, rel)
        with open(src, "rb") as fh:
            digest = base64.urlsafe_b64encode(hashlib.sha256(fh.read()).digest()).rstrip(b"=").decode()
        if digest != record[rel]:
            sys.exit("PyYAML file differs from its wheel RECORD: %s" % rel)
        checked.append((src, dest))
    return checked


def main(argv):
    stage = arg(argv, "--stage")
    manifest = arg(argv, "--manifest")
    site = arg(argv, "--pyyaml-site")
    det = detector_files(stage, manifest)
    yml = pyyaml_files(site)
    if os.path.exists(VENDOR):
        shutil.rmtree(VENDOR)
    rows = []
    for src, dest in det + yml:
        target = os.path.join(VENDOR, dest)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(src, target)
        rows.append((dest, sha256(target)))
    rows.sort()
    with open(os.path.join(VENDOR, "MANIFEST.sha256"), "w", encoding="utf-8", newline="\n") as fh:
        for dest, h in rows:
            fh.write("%s  %s\n" % (h, dest))
    print("vendor/: %d files (detector %d, PyYAML %d)" % (len(rows), len(det), len(yml)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
