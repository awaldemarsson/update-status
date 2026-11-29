#!/usr/bin/env python3
"""stctl - configure and manage the server's Syncthing for the update system.

Folder layout:
  stage-<id>   Receive Only, shared ONLY with the master PC. The master
               pushes its updated content here.
  <id>         Send Only, shared with the approved clients. Clients can
               never change what the server distributes.

`publish` copies a staging folder into its live folder. That is the one
deliberate step between "the master changed something" and "150 clients
receive it".

Commands (run as root):
  stctl.py setup [--gui-password PW]   options, GUI, folders, master device (repeatable)
  stctl.py sync-devices [--dry-run]    share live folders with hosts approved in statusd
  stctl.py publish ID... | --all [--scan] [--force]
  stctl.py status                      folders, devices, connections, completion
  stctl.py show-id                     this server's Syncthing device ID

Only the Python standard library is used (and clamscan, for publish --scan).
"""

import argparse
import configparser
import json
import os
import pwd
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

DEFAULT_CONFIG = "/etc/update-sync/sync.ini"
RE_ID = re.compile(r"[A-Za-z0-9._-]{1,58}")
RE_DEVICE = re.compile(r"[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}")
RE_HOST = re.compile(r"[A-Z0-9-]{1,15}")
SYNCTHING_INTERNAL = [".stfolder", ".stignore", ".stversions", ".stglobalignore",
                      "~syncthing~*", ".syncthing.*"]


class Fail(Exception):
    pass


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

class Config:
    def __init__(self, path):
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        if not cp.read(path, encoding="utf-8"):
            raise Fail(f"cannot read config file {path}")
        s = cp["syncthing"] if "syncthing" in cp else {}
        self.home = s.get("home", "/var/lib/syncthing")
        self.url = s.get("url", "http://127.0.0.1:8384").rstrip("/")
        self.user = s.get("user", "syncthing")
        self.listen = [a.strip() for a in s.get("listen", "tcp://0.0.0.0:22000").split(",") if a.strip()]
        self.gui_user = s.get("gui_user", "admin")
        self.state_dir = s.get("state_dir", "/var/lib/update-sync")

        self.live = self._folders(cp, "folders")
        self.staging = self._folders(cp, "staging")
        for fid in self.staging:
            if fid not in self.live:
                raise Fail(f"[staging] {fid} has no matching entry in [folders]")

        m = cp["master"] if "master" in cp else {}
        self.master_id = m.get("device_id", "").strip().upper()
        if self.master_id and not RE_DEVICE.fullmatch(self.master_id):
            raise Fail("[master] device_id is not a valid Syncthing device ID")
        self.master_name = m.get("name", "MASTER").strip() or "MASTER"
        self.master_addresses = [a.strip() for a in m.get("addresses", "dynamic").split(",") if a.strip()]

        self.statusd_db = cp["statusd"].get("db", "/var/lib/statusd/status.db") if "statusd" in cp else \
            "/var/lib/statusd/status.db"

    @staticmethod
    def _folders(cp, section):
        out = {}
        if section in cp:
            for fid, path in cp[section].items():
                if not RE_ID.fullmatch(fid):
                    raise Fail(f"[{section}] invalid folder id {fid!r}")
                out[fid] = os.path.abspath(path.strip())
        return out


# --------------------------------------------------------------------------
# Syncthing REST API
# --------------------------------------------------------------------------

class Api:
    def __init__(self, cfg):
        self.cfg = cfg
        self.url = cfg.url
        self._key = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def key(self):
        if self._key is None:
            path = os.path.join(self.cfg.home, "config.xml")
            try:
                root = ET.parse(path).getroot()
            except (OSError, ET.ParseError) as e:
                raise Fail(f"cannot read Syncthing config {path}: {e} (is syncthing-server running?)")
            k = root.findtext("gui/apikey")
            if not k:
                raise Fail(f"no API key in {path}")
            self._key = k.strip()
        return self._key

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"X-API-Key": self.key(), "Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=30) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise Fail(f"Syncthing API {method} {path}: HTTP {e.code} {e.read()[:300]!r}")
        except urllib.error.URLError as e:
            raise Fail(f"cannot reach Syncthing at {self.url}: {e.reason}")
        return json.loads(raw) if raw.strip() else None

    def get(self, path):
        return self.call("GET", path)

    def wait(self, seconds=60):
        deadline = time.time() + seconds
        while True:
            try:
                self.get("/rest/system/ping")
                return
            except Fail:
                if time.time() > deadline:
                    raise
                time.sleep(2)


def q(s):
    return urllib.parse.quote(s, safe="")


# --------------------------------------------------------------------------
# setup
# --------------------------------------------------------------------------

def ensure_dir(path, owner):
    os.makedirs(path, exist_ok=True)
    marker = os.path.join(path, ".stfolder")
    os.makedirs(marker, exist_ok=True)
    try:
        pw = pwd.getpwnam(owner)
    except KeyError:
        raise Fail(f"user {owner!r} does not exist (create it first, see README)")
    for p in (path, marker):
        os.chown(p, pw.pw_uid, pw.pw_gid)


def put_folder(api, fid, path, ftype, devices, label=None):
    """Create or update a folder, keeping everything we don't manage."""
    existing = {f["id"]: f for f in api.get("/rest/config/folders")}
    if fid in existing:
        f = existing[fid]
    else:
        f = api.get("/rest/config/defaults/folder")
        f["devices"] = []
    f.update({
        "id": fid,
        "label": label or fid,
        "path": path,
        "type": ftype,
        "ignorePerms": True,        # Windows clients: don't sync Unix permissions
        "fsWatcherEnabled": True,
        "rescanIntervalS": 3600,
        "paused": False,
    })
    have = {d["deviceID"] for d in f.get("devices", [])}
    for dev in devices:
        if dev not in have:
            f["devices"].append({"deviceID": dev, "introducedBy": "", "encryptionPassword": ""})
    api.call("PUT", f"/rest/config/folders/{q(fid)}", f)
    return fid not in existing


def put_device(api, device_id, name, addresses):
    existing = {d["deviceID"]: d for d in api.get("/rest/config/devices")}
    d = existing.get(device_id) or api.get("/rest/config/defaults/device")
    d.update({"deviceID": device_id, "name": name, "addresses": addresses,
              "introducer": False, "autoAcceptFolders": False, "paused": False})
    api.call("PUT", f"/rest/config/devices/{q(device_id)}", d)
    return device_id not in existing


def cmd_setup(cfg, api, gui_password):
    api.wait()
    me = api.get("/rest/system/status")["myID"]

    api.call("PATCH", "/rest/config/options", {
        "listenAddresses": cfg.listen,
        "globalAnnounceEnabled": False,   # no internet discovery
        "localAnnounceEnabled": False,    # no LAN broadcasts
        "relaysEnabled": False,
        "natEnabled": False,
        "urAccepted": -1,                 # no usage reporting
        "crashReportingEnabled": False,
        "autoUpgradeIntervalH": 0,
        "startBrowser": False,
    })
    gui = {"address": "127.0.0.1:8384", "insecureAdminAccess": False}
    current_gui = api.get("/rest/config/gui")
    new_password = None
    if gui_password or not current_gui.get("user"):
        new_password = gui_password or secrets.token_urlsafe(18)
        gui.update({"user": cfg.gui_user, "password": new_password})
    api.call("PATCH", "/rest/config/gui", gui)

    if cfg.master_id:
        created = put_device(api, cfg.master_id, cfg.master_name, cfg.master_addresses)
        print(f"master device {cfg.master_name} ({cfg.master_id}) {'added' if created else 'updated'}")
    else:
        print("note: [master] device_id is empty; staging folders are created but not shared yet")

    for fid, path in cfg.live.items():
        ensure_dir(path, cfg.user)
        created = put_folder(api, fid, path, "sendonly", [], label=f"{fid} (live)")
        print(f"folder {fid:<20} Send Only    {path} {'(created)' if created else ''}")
    for fid, path in cfg.staging.items():
        ensure_dir(path, cfg.user)
        sid = f"stage-{fid}"
        created = put_folder(api, sid, path, "receiveonly", [cfg.master_id] if cfg.master_id else [],
                             label=f"{fid} (staging from master)")
        print(f"folder {sid:<20} Receive Only {path} {'(created)' if created else ''}")

    print(f"\nThis server's device ID: {me}")
    if new_password:
        print(f"GUI login (through an SSH tunnel to 127.0.0.1:8384): {cfg.gui_user} / {new_password}")
        print("Store this password safely; it is not shown again.")


# --------------------------------------------------------------------------
# sync-devices: approved statusd hosts -> Syncthing devices
# --------------------------------------------------------------------------

def approved_hosts(db_path):
    if not os.path.exists(db_path):
        raise Fail(f"statusd database not found: {db_path}")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        rows = con.execute("SELECT host, syncthing_id FROM clients "
                           "WHERE status='approved' AND syncthing_id IS NOT NULL").fetchall()
    finally:
        con.close()
    out = {}
    for host, sid in rows:
        if RE_HOST.fullmatch(host) and RE_DEVICE.fullmatch(sid):
            out[sid] = host
    return out


def cmd_sync_devices(cfg, api, dry_run):
    state_path = os.path.join(cfg.state_dir, "managed-devices.json")
    try:
        with open(state_path, encoding="utf-8") as f:
            managed = set(json.load(f))
    except FileNotFoundError:
        managed = set()

    wanted = approved_hosts(cfg.statusd_db)
    wanted.pop(cfg.master_id, None)
    me = api.get("/rest/system/status")["myID"]
    wanted.pop(me, None)

    devices = {d["deviceID"]: d for d in api.get("/rest/config/devices")}
    changes = []

    for sid, host in sorted(wanted.items(), key=lambda x: x[1]):
        if sid not in devices:
            changes.append(f"add device {host} ({sid})")
            if not dry_run:
                put_device(api, sid, host, ["dynamic"])
        elif devices[sid].get("name") != host:
            changes.append(f"rename device {sid} -> {host}")
            if not dry_run:
                put_device(api, sid, host, devices[sid].get("addresses") or ["dynamic"])
        managed.add(sid)

    remove = sorted(s for s in managed if s not in wanted)

    folders = {f["id"]: f for f in api.get("/rest/config/folders")}
    for fid in cfg.live:
        f = folders.get(fid)
        if f is None:
            raise Fail(f"live folder {fid} does not exist in Syncthing (run 'stctl.py setup')")
        old = f.get("devices", [])
        cur = [d for d in old if d["deviceID"] not in remove]
        removed = len(old) - len(cur)
        have = {d["deviceID"] for d in cur}
        added = [s for s in wanted if s not in have]
        if added or removed:
            for s in added:
                cur.append({"deviceID": s, "introducedBy": "", "encryptionPassword": ""})
            changes.append(f"folder {fid}: share with {len(added)} new device(s), unshare {removed}")
            if not dry_run:
                api.call("PATCH", f"/rest/config/folders/{q(fid)}", {"devices": cur})

    for sid in remove:
        if sid in devices:
            changes.append(f"remove device {devices[sid].get('name', '?')} ({sid}): no longer approved")
            if not dry_run:
                api.call("DELETE", f"/rest/config/devices/{q(sid)}")
        if not dry_run:
            managed.discard(sid)

    if not dry_run:
        os.makedirs(cfg.state_dir, exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(sorted(managed), f)
        os.replace(tmp, state_path)

    for c in changes:
        print(("would " if dry_run else "") + c)
    if not changes:
        print(f"up to date: {len(wanted)} approved client device(s)")


# --------------------------------------------------------------------------
# publish: staging -> live
# --------------------------------------------------------------------------

def _internal(name):
    return (name in (".stfolder", ".stignore", ".stversions", ".stglobalignore")
            or name.startswith("~syncthing~") or name.startswith(".syncthing."))


def mirror(src, dst, owner):
    """Make dst an exact copy of src (files, modification times), skipping
    Syncthing's own files. Returns a list of change descriptions."""
    pw = pwd.getpwnam(owner)
    changes = []
    want = set()
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames
                             if not _internal(d) and not os.path.islink(os.path.join(dirpath, d)))
        rel_dir = os.path.relpath(dirpath, src)
        out_dir = dst if rel_dir == "." else os.path.join(dst, rel_dir)
        if not os.path.isdir(out_dir):
            os.makedirs(out_dir)
            os.chown(out_dir, pw.pw_uid, pw.pw_gid)
        if rel_dir != ".":
            want.add(os.path.normpath(rel_dir))
        for name in sorted(filenames):
            if _internal(name):
                continue
            s_path = os.path.join(dirpath, name)
            if os.path.islink(s_path) or not os.path.isfile(s_path):
                continue
            rel = os.path.normpath(os.path.join(rel_dir, name))
            want.add(rel)
            d_path = os.path.join(dst, rel)
            st = os.stat(s_path)
            try:
                dt_ = os.stat(d_path)
                if dt_.st_size == st.st_size and dt_.st_mtime_ns == st.st_mtime_ns:
                    continue
                changes.append(f"update {rel}")
            except FileNotFoundError:
                changes.append(f"add    {rel}")
            tmp = os.path.join(os.path.dirname(d_path), f".publish-{os.getpid()}-{name}")
            shutil.copyfile(s_path, tmp)
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
            os.chmod(tmp, 0o640)
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
            os.replace(tmp, d_path)
    # delete what is no longer in staging (deepest first)
    for dirpath, dirnames, filenames in os.walk(dst, topdown=False):
        rel_dir = os.path.relpath(dirpath, dst)
        if any(_internal(part) for part in rel_dir.split(os.sep)):
            continue
        for name in filenames:
            if _internal(name):
                continue
            rel = os.path.normpath(os.path.join(rel_dir, name))
            if rel not in want:
                os.remove(os.path.join(dirpath, name))
                changes.append(f"delete {rel}")
        if rel_dir != "." and os.path.normpath(rel_dir) not in want and not os.listdir(dirpath):
            os.rmdir(dirpath)
    return changes


def cmd_publish(cfg, api, ids, scan, force):
    if not cfg.master_id:
        raise Fail("[master] device_id is not set")
    for fid in ids:
        if fid not in cfg.staging:
            raise Fail(f"{fid} has no [staging] folder in sync.ini")
    for fid in ids:
        src, dst = cfg.staging[fid], cfg.live[fid]
        sid = f"stage-{fid}"

        st = api.get(f"/rest/db/status?folder={q(sid)}")
        conns = api.get("/rest/system/connections").get("connections", {})
        connected = conns.get(cfg.master_id, {}).get("connected", False)
        busy = st.get("state") != "idle" or st.get("needFiles", 0) > 0 or st.get("needDeletes", 0) > 0
        if busy and not force:
            raise Fail(f"{sid} is not finished receiving from the master "
                       f"(state {st.get('state')}, {st.get('needFiles', 0)} files to go). Try again later.")
        if not connected and not force:
            raise Fail(f"the master is not connected, so {sid} may not be complete. "
                       f"Connect the master or use --force.")
        if st.get("receiveOnlyChangedFiles", 0) and not force:
            raise Fail(f"{sid} has local changes on the server; revert them in the Syncthing GUI first")

        if scan:
            if not shutil.which("clamscan"):
                raise Fail("clamscan is not installed (apt install clamav), or publish without --scan")
            print(f"Scanning {src} with ClamAV ...")
            r = subprocess.run(["clamscan", "-r", "--infected", "--no-summary", src])
            if r.returncode == 1:
                raise Fail(f"ClamAV found infected files in {src}; nothing published")
            if r.returncode != 0:
                raise Fail("clamscan failed; nothing published")

        print(f"Publishing {fid}: {src} -> {dst}")
        changes = mirror(src, dst, cfg.user)
        for line in changes[:50]:
            print("  " + line)
        if len(changes) > 50:
            print(f"  ... and {len(changes) - 50} more")
        print(f"  {len(changes)} change(s)")
        if changes:
            api.call("POST", f"/rest/db/scan?folder={q(fid)}")


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------

def cmd_status(cfg, api):
    me = api.get("/rest/system/status")["myID"]
    devices = {d["deviceID"]: d.get("name", "") for d in api.get("/rest/config/devices")}
    conns = api.get("/rest/system/connections").get("connections", {})
    print(f"Server device ID: {me}\n")
    print(f"{'FOLDER':<22}{'TYPE':<13}{'STATE':<12}{'FILES':>8}  PATH")
    for f in api.get("/rest/config/folders"):
        st = api.get(f"/rest/db/status?folder={q(f['id'])}")
        print(f"{f['id']:<22}{f['type']:<13}{st.get('state', '?'):<12}{st.get('localFiles', 0):>8}  {f['path']}")
    print(f"\n{'DEVICE':<16}{'CONNECTED':<11}{'COMPLETION':>10}  ID")
    for sid, name in sorted(devices.items(), key=lambda x: x[1]):
        if sid == me:
            continue
        c = api.get(f"/rest/db/completion?device={q(sid)}")
        print(f"{name[:15]:<16}{'yes' if conns.get(sid, {}).get('connected') else 'no':<11}"
              f"{c.get('completion', 0):>9.1f}%  {sid}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Manage the server's Syncthing for the update system")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup", help="configure options, GUI, folders and the master device")
    p.add_argument("--gui-password", help="set this GUI password (default: random, only on first setup)")
    p = sub.add_parser("sync-devices", help="share live folders with clients approved in statusd")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("publish", help="copy staging folders (from the master) into live folders")
    p.add_argument("ids", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--scan", action="store_true", help="scan the staging folder with ClamAV first")
    p.add_argument("--force", action="store_true", help="publish even if the master is offline or not finished")
    sub.add_parser("status", help="folders, devices and connections")
    sub.add_parser("show-id", help="print this server's device ID")
    args = ap.parse_args(argv)

    try:
        cfg = Config(args.config)
        api = Api(cfg)
        if args.cmd == "setup":
            cmd_setup(cfg, api, args.gui_password)
        elif args.cmd == "sync-devices":
            cmd_sync_devices(cfg, api, args.dry_run)
        elif args.cmd == "publish":
            ids = sorted(cfg.staging) if args.all else args.ids
            if not ids:
                raise Fail("give folder ids or --all")
            cmd_publish(cfg, api, ids, args.scan, args.force)
        elif args.cmd == "status":
            cmd_status(cfg, api)
        elif args.cmd == "show-id":
            print(api.get("/rest/system/status")["myID"])
    except Fail as e:
        sys.exit(f"stctl: {e}")


if __name__ == "__main__":
    main()
