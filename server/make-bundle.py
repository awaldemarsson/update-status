#!/usr/bin/env python3
"""make-bundle - write a signed offline update bundle to a USB stick.

Copies the content folders (the same folders Syncthing distributes) to
<stick>/UPDATE/content/<folder-id>/ and writes a manifest listing every file
with its size, SHA-256 hash and modification time. The manifest is signed with
the bundle signing key (RSA, via the openssl command). The clients verify the
signature and every hash before they apply anything.

Each run writes a full, current copy of the content, so a client that missed
several updates catches up from one stick. Files that are already correct on
the stick are not copied again.

Usage:
  sudo make-bundle.py [--config FILE] [--dry-run] [--verify] [--clear-reports] MOUNTPOINT

Only the Python standard library and the openssl command are used.
"""

import argparse
import configparser
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time

VERSION = "1.0"
DEFAULT_CONFIG = "/etc/update-bundle/bundle.ini"
BUNDLE_DIR = "UPDATE"
FORMAT = 1
MTIME_TOLERANCE_NS = 2_100_000_000   # FAT/exFAT store times with 2 s / 10 ms resolution

RE_FOLDER = re.compile(r"[A-Za-z0-9._-]{1,64}")
RE_HOST = re.compile(r"[A-Z0-9-]{1,15}")
WIN_BAD_CHARS = re.compile(r'[<>:"|?*\\\x00-\x1f]')
WIN_RESERVED = {"CON", "PRN", "AUX", "NUL",
                *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class BundleError(Exception):
    pass


def is_syncthing_internal(name):
    """Syncthing's own marker, ignore and temporary files are never distributed."""
    return (name in (".stfolder", ".stignore", ".stversions", ".stglobalignore")
            or name.startswith("~syncthing~") or name.startswith(".syncthing."))


def check_windows_name(component, rel):
    if (component in ("", ".", "..") or WIN_BAD_CHARS.search(component)
            or component.endswith((" ", ".")) or len(component) > 255
            or component.split(".")[0].upper() in WIN_RESERVED):
        raise BundleError(f"file name is not valid on Windows: {rel!r}")


# --------------------------------------------------------------------------
# Hashing with a cache, so unchanged files are not re-read on every run
# --------------------------------------------------------------------------

class HashCache:
    def __init__(self, path):
        self.path = path
        self.data = {}
        self.dirty = False
        try:
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            print(f"warning: ignoring unreadable hash cache {path}", file=sys.stderr)

    def sha256(self, path, st):
        key = os.path.abspath(path)
        hit = self.data.get(key)
        if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
            return hit[2]
        digest = sha256_file(path)
        self.data[key] = [st.st_size, st.st_mtime_ns, digest]
        self.dirty = True
        return digest

    def save(self, seen):
        # drop entries for files that no longer exist
        self.data = {k: v for k, v in self.data.items() if k in seen}
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# Scanning the source folders
# --------------------------------------------------------------------------

def scan_folder(folder_id, root, cache, seen):
    if not os.path.isdir(root):
        raise BundleError(f"source folder for {folder_id!r} does not exist: {root}")
    files, lower_names = [], {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if not is_syncthing_internal(d)
                             and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            if is_syncthing_internal(name):
                continue
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if not os.path.isfile(full) or os.path.islink(full):
                print(f"warning: skipping non-regular file {full}", file=sys.stderr)
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            for comp in rel.split("/"):
                check_windows_name(comp, f"{folder_id}/{rel}")
            low = rel.lower()
            if low in lower_names:
                raise BundleError(f"{folder_id}: {rel!r} and {lower_names[low]!r} differ only in "
                                  f"letter case, which Windows cannot store side by side")
            lower_names[low] = rel
            if len(rel) > 200:
                print(f"warning: long path ({len(rel)} chars) may exceed Windows' 260 limit: "
                      f"{folder_id}/{rel}", file=sys.stderr)
            seen.add(os.path.abspath(full))
            files.append({"p": rel, "s": st.st_size, "h": cache.sha256(full, st),
                          "m": st.st_mtime_ns, "_src": full})
    return files


def registered_hosts(db_path):
    """Hosts statusd already knows; their USB reports then omit the token hash."""
    if not db_path or not os.path.exists(db_path):
        return []
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
        try:
            rows = con.execute("SELECT host FROM clients WHERE status IN ('pending','approved')").fetchall()
        finally:
            con.close()
    except sqlite3.Error as e:
        print(f"warning: cannot read statusd database {db_path}: {e}", file=sys.stderr)
        return []
    return sorted(r[0] for r in rows if RE_HOST.fullmatch(r[0]))


# --------------------------------------------------------------------------
# Writing the stick
# --------------------------------------------------------------------------

def next_sequence(state_dir):
    path = os.path.join(state_dir, "last_sequence")
    last = 0
    try:
        with open(path, encoding="ascii") as f:
            last = int(f.read().strip() or 0)
    except FileNotFoundError:
        pass
    return max(int(time.time()), last + 1), path


def remove_empty_dirs(top):
    for dirpath, dirnames, filenames in os.walk(top, topdown=False):
        if dirpath != top and not os.listdir(dirpath):
            os.rmdir(dirpath)


def copy_file(src, dst, expected):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".bundle-tmp"
    shutil.copyfile(src, tmp)
    st = os.stat(src)
    if st.st_size != expected["s"] or st.st_mtime_ns != expected["m"]:
        os.remove(tmp)
        raise BundleError(f"source file changed while the bundle was being built: {src} "
                          f"(run again when the content is stable)")
    os.replace(tmp, dst)
    os.utime(dst, ns=(expected["m"], expected["m"]))


def build(args, cfg):
    mount = os.path.abspath(args.mountpoint)
    if not os.path.isdir(mount):
        raise BundleError(f"{mount} is not a directory")
    if not args.allow_non_mount and not os.path.ismount(mount):
        raise BundleError(f"{mount} is not a mount point (use --allow-non-mount for testing)")

    b = cfg["bundle"]
    key = b.get("signing_key", "/etc/update-bundle/signing.key")
    state_dir = b.get("state_dir", "/var/lib/update-bundle")
    if not os.path.isfile(key):
        raise BundleError(f"signing key not found: {key}")
    if "folders" not in cfg or not cfg["folders"]:
        raise BundleError("no [folders] configured")

    folders = {}
    for fid, src in cfg["folders"].items():
        if not RE_FOLDER.fullmatch(fid):
            raise BundleError(f"invalid folder id {fid!r}")
        folders[fid] = os.path.abspath(src)

    print(f"Scanning {len(folders)} source folder(s) ...")
    cache = HashCache(os.path.join(state_dir, "hashcache.json"))
    seen = set()
    scanned = {fid: scan_folder(fid, src, cache, seen) for fid, src in folders.items()}
    if not args.dry_run:
        cache.save(seen)

    root = os.path.join(mount, BUNDLE_DIR)
    content = os.path.join(root, "content")
    reports = os.path.join(root, "reports")

    # Expected files on the stick, by exact relative path
    expected = {}
    for fid, files in scanned.items():
        for f in files:
            expected[os.path.join(content, fid, *f["p"].split("/"))] = f

    # Plan deletions first. Deleting before copying is also correct on
    # case-insensitive file systems (exFAT), where "a.pdf" and "A.pdf" are one file.
    to_delete = []
    if os.path.isdir(content):
        for dirpath, _dirs, filenames in os.walk(content):
            for name in filenames:
                p = os.path.join(dirpath, name)
                if p not in expected:
                    to_delete.append(p)

    to_copy, skipped = [], 0
    for dst, f in expected.items():
        try:
            st = os.stat(dst)
        except FileNotFoundError:
            to_copy.append((dst, f))
            continue
        if st.st_size == f["s"] and abs(st.st_mtime_ns - f["m"]) <= MTIME_TOLERANCE_NS:
            if not args.verify or sha256_file(dst) == f["h"]:
                skipped += 1
                continue
        to_copy.append((dst, f))

    copy_bytes = sum(f["s"] for _, f in to_copy)
    total_files = sum(len(v) for v in scanned.values())
    total_bytes = sum(f["s"] for v in scanned.values() for f in v)
    print(f"Content: {total_files} files, {total_bytes / 1e9:.2f} GB")
    print(f"Stick:   {len(to_copy)} to copy ({copy_bytes / 1e9:.2f} GB), "
          f"{skipped} already up to date, {len(to_delete)} to delete")

    pending_reports = []
    if os.path.isdir(reports):
        pending_reports = [n for n in os.listdir(reports) if n.endswith(".json")]
    if pending_reports and not args.clear_reports:
        print(f"Note: {len(pending_reports)} client report(s) on the stick are kept. Import them with "
              f"'statusd.py import-reports {reports}', then use --clear-reports next time.")

    if args.dry_run:
        for p in to_delete:
            print(f"  delete {os.path.relpath(p, mount)}")
        for dst, _ in to_copy:
            print(f"  copy   {os.path.relpath(dst, mount)}")
        print("Dry run: nothing written.")
        return

    free = shutil.disk_usage(mount).free + sum(os.path.getsize(p) for p in to_delete)
    if copy_bytes > free:
        raise BundleError(f"not enough space on the stick: need {copy_bytes / 1e9:.2f} GB, "
                          f"about {free / 1e9:.2f} GB available")

    # Invalidate the old bundle first, so an interrupted run never leaves a
    # stick whose signed manifest disagrees with its files.
    os.makedirs(root, exist_ok=True)
    for name in ("manifest.sig", "manifest.json"):
        try:
            os.remove(os.path.join(root, name))
        except FileNotFoundError:
            pass

    for p in to_delete:
        os.remove(p)
    if os.path.isdir(content):
        remove_empty_dirs(content)

    done = 0
    for dst, f in to_copy:
        copy_file(f["_src"], dst, f)
        done += f["s"]
        if copy_bytes:
            print(f"\r  copied {done / 1e9:.2f} / {copy_bytes / 1e9:.2f} GB", end="", flush=True)
    if to_copy:
        print()

    os.makedirs(reports, exist_ok=True)
    if args.clear_reports:
        for n in pending_reports:
            os.remove(os.path.join(reports, n))
        if pending_reports:
            print(f"Removed {len(pending_reports)} old client report(s).")

    seq, seq_path = next_sequence(state_dir)
    manifest = {
        "format": FORMAT,
        "sequence": seq,
        "created": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "generator": f"make-bundle {VERSION}",
        "registered_hosts": registered_hosts(b.get("statusd_db", "")),
        "folders": {fid: {"files": [{k: v for k, v in f.items() if k != "_src"} for f in files]}
                    for fid, files in scanned.items()},
    }
    body = json.dumps(manifest, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    mtmp = os.path.join(root, "manifest.json.tmp")
    stmp = os.path.join(root, "manifest.sig.tmp")
    with open(mtmp, "wb") as fh:
        fh.write(body)
    r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", stmp, mtmp])
    if r.returncode != 0:
        os.remove(mtmp)
        raise BundleError("openssl could not sign the manifest")
    os.replace(mtmp, os.path.join(root, "manifest.json"))
    os.replace(stmp, os.path.join(root, "manifest.sig"))

    os.makedirs(state_dir, exist_ok=True)
    with open(seq_path, "w", encoding="ascii") as fh:
        fh.write(str(seq))

    print("Flushing data to the stick ...")
    os.sync()
    print(f"Bundle {seq} written to {root} "
          f"({len(manifest['registered_hosts'])} registered hosts listed).")
    print(f"You can now unmount the stick:  sudo umount {mount}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Write a signed offline update bundle to a USB stick")
    ap.add_argument("mountpoint", help="where the USB stick is mounted, e.g. /mnt/usb")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    ap.add_argument("--verify", action="store_true",
                    help="re-hash files already on the stick instead of trusting size and time")
    ap.add_argument("--clear-reports", action="store_true",
                    help="delete client reports on the stick (import them first)")
    ap.add_argument("--allow-non-mount", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str          # keep folder ids exactly as written
    if not cfg.read(args.config, encoding="utf-8"):
        sys.exit(f"make-bundle: cannot read config file {args.config}")
    if "bundle" not in cfg:
        cfg["bundle"] = {}
    try:
        build(args, cfg)
    except BundleError as e:
        sys.exit(f"make-bundle: {e}")


if __name__ == "__main__":
    main()
