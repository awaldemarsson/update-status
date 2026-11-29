#!/usr/bin/env python3
"""statusd - status receiver for offline update clients.

Receives small JSON status reports from the Windows clients (through nginx on
the Wi-Fi side), stores them in SQLite, and serves an overview page and a JSON
API for a supervisor system on a separate, localhost-only admin port.

Only the Python 3 standard library is used, so nothing needs to be installed
with pip on the isolated network.

Commands:
  statusd.py [--config FILE] serve
  statusd.py [--config FILE] list [--pending]
  statusd.py [--config FILE] approve HOST... | --all-pending
  statusd.py [--config FILE] revoke HOST...
  statusd.py [--config FILE] forget HOST...
  statusd.py [--config FILE] import-reports DIRECTORY
  statusd.py [--config FILE] events [--limit N]

Trust model: a client creates a random token on its first run. The first report
from an unknown host name registers that host as "pending" with the token's
hash. An administrator approves pending hosts with `approve`. After that, only
reports carrying the same token are accepted for that host name.
"""

import argparse
import configparser
import datetime as dt
import hashlib
import hmac
import html
import json
import logging
import os
import re
import signal
import sqlite3
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.1"
DEFAULT_CONFIG = "/etc/statusd/statusd.ini"
MAX_BODY = 4096

log = logging.getLogger("statusd")

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

DEFAULTS = {
    "server": {
        "db": "/var/lib/statusd/status.db",
        "client_listen": "127.0.0.1:8081",
        "admin_listen": "127.0.0.1:8082",
        "trust_proxy_header": "yes",
        "rate_limit_seconds": "60",
        "max_pending": "500",
        "keep_reports_days": "90",
        "keep_events_days": "365",
    },
    "policy": {
        "stale_hours": "36",
        "offline_stale_days": "45",
        "max_sig_age_days": "8",
        "min_windows_build": "",
        "required_packages": "",
    },
    "syncthing": {
        "enabled": "no",
        "url": "http://127.0.0.1:8384",
        "api_key_file": "/etc/statusd/syncthing.apikey",
        "poll_seconds": "300",
        "timeout_seconds": "5",
    },
}


def load_config(path):
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_dict(DEFAULTS)
    if path is None:
        if os.path.exists(DEFAULT_CONFIG):
            cp.read(DEFAULT_CONFIG, encoding="utf-8")
    elif not cp.read(path, encoding="utf-8"):
        sys.exit(f"statusd: cannot read config file {path}")
    return cp


def parse_listen(value):
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"bad listen address {value!r} (expected host:port)")
    return host, int(port)


# --------------------------------------------------------------------------
# Validation of client reports
# --------------------------------------------------------------------------

RE_HOST = re.compile(r"[A-Za-z0-9-]{1,15}")
RE_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,64}")
RE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)")
RE_BUILD = re.compile(r"\d{4,6}\.\d{1,6}")
RE_VERSION = re.compile(r"\d{1,6}(?:\.\d{1,6}){1,3}")
RE_PKG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RE_FOLDER = re.compile(r"[A-Za-z0-9._-]{1,64}")
RE_STATE = re.compile(r"[a-z-]{1,20}")
RE_STID = re.compile(r"[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}")
PKG_RESULTS = {"ok", "failed", "pending", "skipped"}


class Invalid(Exception):
    pass


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise Invalid(f"duplicate key {k!r}")
        d[k] = v
    return d


def _reject_float(_s):
    raise Invalid("floating point numbers are not accepted")


def _reject_constant(_s):
    raise Invalid("NaN/Infinity are not accepted")


def _obj(v, required, optional, name):
    if not isinstance(v, dict):
        raise Invalid(f"{name}: expected object")
    keys = set(v)
    missing = required - keys
    extra = keys - required - optional
    if missing:
        raise Invalid(f"{name}: missing {sorted(missing)}")
    if extra:
        raise Invalid(f"{name}: unexpected {sorted(extra)}")
    return v


def _str(v, rx, name):
    if not isinstance(v, str) or not rx.fullmatch(v):
        raise Invalid(f"{name}: invalid value")
    return v


def _int(v, lo, hi, name):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise Invalid(f"{name}: invalid value")
    return v


def _bool(v, name):
    if not isinstance(v, bool):
        raise Invalid(f"{name}: expected true/false")
    return v


def _list(v, maxlen, name):
    if not isinstance(v, list) or len(v) > maxlen:
        raise Invalid(f"{name}: expected list of at most {maxlen} items")
    return v


def parse_strict_json(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("body is not UTF-8")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes,
                          parse_float=_reject_float, parse_constant=_reject_constant)
    except json.JSONDecodeError:
        raise Invalid("body is not valid JSON")


def validate_report(raw, require_token=True):
    """Parse and validate a raw report body.

    Network reports carry the client's token (require_token=True). USB reports
    don't: they are authenticated with an HMAC instead (require_token=False).

    Returns (token_or_None, normalized_report). The normalized report contains
    only known, validated fields; the token is never stored.
    """
    data = parse_strict_json(raw)
    required = {"host", "time", "agent_version", "windows_build"}
    if require_token:
        required = required | {"token"}
    _obj(data, required,
         {"defender", "packages", "folders", "syncthing_id",
          "uptime_hours", "disk_free_gb", "bundle_sequence"}, "report")
    return _validate_fields(data, require_token)


def _validate_fields(data, require_token):
    rep = {
        "host": _str(data["host"], RE_HOST, "host").upper(),
        "time": _str(data["time"], RE_TIME, "time"),
        "agent_version": _str(data["agent_version"], RE_VERSION, "agent_version"),
        "windows_build": _str(data["windows_build"], RE_BUILD, "windows_build"),
    }
    token = _str(data["token"], RE_TOKEN, "token") if require_token else None

    if "defender" in data:
        d = _obj(data["defender"], {"sig_version", "sig_age_days", "realtime"},
                 {"engine_version", "platform_version"}, "defender")
        rep["defender"] = {
            "sig_version": _str(d["sig_version"], RE_VERSION, "defender.sig_version"),
            "sig_age_days": _int(d["sig_age_days"], 0, 100000, "defender.sig_age_days"),
            "realtime": _bool(d["realtime"], "defender.realtime"),
        }
        for k in ("engine_version", "platform_version"):
            if k in d:
                rep["defender"][k] = _str(d[k], RE_VERSION, f"defender.{k}")

    if "packages" in data:
        pkgs = []
        for i, p in enumerate(_list(data["packages"], 200, "packages")):
            p = _obj(p, {"id", "result"}, {"code", "time"}, f"packages[{i}]")
            if not isinstance(p["result"], str) or p["result"] not in PKG_RESULTS:
                raise Invalid(f"packages[{i}].result: expected one of {sorted(PKG_RESULTS)}")
            item = {"id": _str(p["id"], RE_PKG, f"packages[{i}].id"), "result": p["result"]}
            if "code" in p:
                item["code"] = _int(p["code"], -2**31, 2**32 - 1, f"packages[{i}].code")
            if "time" in p:
                item["time"] = _str(p["time"], RE_TIME, f"packages[{i}].time")
            pkgs.append(item)
        rep["packages"] = pkgs

    if "folders" in data:
        folders = []
        for i, f in enumerate(_list(data["folders"], 50, "folders")):
            f = _obj(f, {"id", "state", "need_files", "local_changes"}, set(), f"folders[{i}]")
            folders.append({
                "id": _str(f["id"], RE_FOLDER, f"folders[{i}].id"),
                "state": _str(f["state"], RE_STATE, f"folders[{i}].state"),
                "need_files": _int(f["need_files"], 0, 10**9, f"folders[{i}].need_files"),
                "local_changes": _int(f["local_changes"], 0, 10**9, f"folders[{i}].local_changes"),
            })
        rep["folders"] = folders

    if "syncthing_id" in data:
        rep["syncthing_id"] = _str(data["syncthing_id"], RE_STID, "syncthing_id")
    if "uptime_hours" in data:
        rep["uptime_hours"] = _int(data["uptime_hours"], 0, 10**6, "uptime_hours")
    if "disk_free_gb" in data:
        rep["disk_free_gb"] = _int(data["disk_free_gb"], 0, 10**6, "disk_free_gb")
    if "bundle_sequence" in data:
        rep["bundle_sequence"] = _int(data["bundle_sequence"], 0, 10**12, "bundle_sequence")

    return token, rep


RE_HEX64 = re.compile(r"[0-9a-f]{64}")
MAX_USB_FILE = 16384


def validate_usb_file(raw):
    """Parse a report file written to a USB stick by Send-Status.ps1 -ToFolder.

    Format: {"format": 1, "host": ..., "payload": "<report JSON as a string>",
             "hmac": "<hex HMAC-SHA256 of the payload bytes>",
             "token_hash": "<hex SHA-256 of the token>"   (only for unregistered hosts)}
    The HMAC key is the raw SHA-256 of the client's token, which the server
    already stores. The token itself never leaves the client.

    Returns (host, payload_bytes, hmac_hex, token_hash_or_None, report).
    """
    w = parse_strict_json(raw)
    _obj(w, {"format", "host", "payload", "hmac"}, {"token_hash"}, "file")
    if _int(w["format"], 0, 1000, "format") != 1:
        raise Invalid("unsupported report file format")
    host = _str(w["host"], RE_HOST, "host").upper()
    if not isinstance(w["payload"], str) or len(w["payload"]) > MAX_BODY:
        raise Invalid("payload: invalid")
    mac = _str(w["hmac"], RE_HEX64, "hmac")
    th = _str(w["token_hash"], RE_HEX64, "token_hash") if "token_hash" in w else None
    payload = w["payload"].encode("utf-8")
    _, rep = validate_report(payload, require_token=False)
    if rep["host"] != host:
        raise Invalid("host in file and payload differ")
    return host, payload, mac, th, rep


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    host           TEXT PRIMARY KEY,
    token_hash     TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('pending','approved','revoked')),
    syncthing_id   TEXT,
    first_seen     TEXT NOT NULL,
    approved_at    TEXT,
    last_ip        TEXT,
    last_report_at TEXT,
    last_report    TEXT
);
CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY,
    host        TEXT NOT NULL,
    received_at TEXT NOT NULL,
    report      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_host_time ON reports (host, received_at);
CREATE TABLE IF NOT EXISTS events (
    id     INTEGER PRIMARY KEY,
    at     TEXT NOT NULL,
    host   TEXT,
    ip     TEXT,
    kind   TEXT NOT NULL,
    detail TEXT
);
"""


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t):
    return t.isoformat().replace("+00:00", "Z")


def parse_iso(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def db_connect(path):
    con = sqlite3.connect(path, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def db_init(path):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    con = db_connect(path)
    with con:
        con.executescript(SCHEMA)
        # Columns added in 1.1 (USB reports); add them to older databases
        for table, column, decl in (("clients", "last_source", "TEXT"),
                                    ("reports", "source", "TEXT NOT NULL DEFAULT 'network'"),
                                    ("reports", "client_time", "TEXT")):
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
            if column not in cols:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        con.execute("CREATE INDEX IF NOT EXISTS reports_dedupe ON reports (host, source, client_time)")
    con.close()


def add_event(con, kind, host=None, ip=None, detail=None):
    con.execute("INSERT INTO events (at, host, ip, kind, detail) VALUES (?,?,?,?,?)",
                (iso(utcnow()), host, ip, kind, detail))


# --------------------------------------------------------------------------
# Application state
# --------------------------------------------------------------------------

class App:
    def __init__(self, cfg):
        s, p, y = cfg["server"], cfg["policy"], cfg["syncthing"]
        self.db_path = s["db"]
        self.client_listen = parse_listen(s["client_listen"])
        self.admin_listen = parse_listen(s["admin_listen"])
        self.trust_proxy = s.getboolean("trust_proxy_header")
        self.rate_limit = s.getint("rate_limit_seconds")
        self.max_pending = s.getint("max_pending")
        self.keep_reports_days = s.getint("keep_reports_days")
        self.keep_events_days = s.getint("keep_events_days")

        self.stale_hours = p.getint("stale_hours")
        self.offline_stale_hours = p.getint("offline_stale_days") * 24
        self.max_sig_age = p.getint("max_sig_age_days")
        mb = p["min_windows_build"].strip()
        if mb and not RE_BUILD.fullmatch(mb):
            raise ValueError("policy.min_windows_build must look like 26100.4652")
        self.min_build = mb or None
        self.required_packages = [x.strip() for x in p["required_packages"].split(",") if x.strip()]
        for x in self.required_packages:
            if not RE_PKG.fullmatch(x):
                raise ValueError(f"policy.required_packages: invalid package id {x!r}")

        self.st_enabled = y.getboolean("enabled")
        self.st_url = y["url"].rstrip("/")
        self.st_key_file = y["api_key_file"]
        self.st_poll = y.getint("poll_seconds")
        self.st_timeout = y.getint("timeout_seconds")

        self.write_lock = threading.Lock()
        self.last_accept = {}
        self.poller = None

    def db(self):
        return db_connect(self.db_path)

    # ---- receiving reports ------------------------------------------------

    def process_report(self, raw, ip):
        """Returns (http_status, response_object)."""
        try:
            token, rep = validate_report(raw)
        except Invalid as e:
            log.warning("rejected report from %s: %s", ip, e)
            return 400, {"error": "invalid report", "detail": str(e)}

        host = rep["host"]
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        now = utcnow()
        mono = time.monotonic()

        with self.write_lock:
            con = self.db()
            try:
                with con:
                    row = con.execute("SELECT * FROM clients WHERE host=?", (host,)).fetchone()
                    if row is None:
                        n = con.execute("SELECT COUNT(*) FROM clients WHERE status='pending'").fetchone()[0]
                        if n >= self.max_pending:
                            add_event(con, "pending_limit", host, ip)
                            log.warning("pending limit reached, ignoring new host %s from %s", host, ip)
                            return 503, {"error": "registration closed"}
                        con.execute(
                            "INSERT INTO clients (host, token_hash, status, syncthing_id, first_seen) "
                            "VALUES (?,?,?,?,?)",
                            (host, token_hash, "pending", rep.get("syncthing_id"), iso(now)))
                        add_event(con, "new_client", host, ip, "registered as pending")
                        log.info("new client %s from %s (pending approval)", host, ip)
                        status = "pending"
                    else:
                        if not hmac.compare_digest(row["token_hash"], token_hash):
                            add_event(con, "token_mismatch", host, ip)
                            log.warning("token mismatch for %s from %s", host, ip)
                            return 403, {"error": "forbidden"}
                        if row["status"] == "revoked":
                            add_event(con, "revoked_report", host, ip)
                            return 403, {"error": "forbidden"}
                        last = self.last_accept.get(host)
                        if last is not None and mono - last < self.rate_limit:
                            return 429, {"error": "too many reports"}
                        status = row["status"]
                        sid = rep.get("syncthing_id")
                        if sid and row["syncthing_id"] and sid != row["syncthing_id"]:
                            add_event(con, "syncthing_id_changed", host, ip,
                                      f"reported {sid}, pinned {row['syncthing_id']}")
                        elif sid and not row["syncthing_id"]:
                            con.execute("UPDATE clients SET syncthing_id=? WHERE host=?", (sid, host))

                    body = json.dumps(rep, separators=(",", ":"))
                    con.execute("UPDATE clients SET last_ip=?, last_report_at=?, last_report=?, "
                                "last_source='network' WHERE host=?",
                                (ip, iso(now), body, host))
                    con.execute("INSERT INTO reports (host, received_at, report, source, client_time) "
                                "VALUES (?,?,?,?,?)",
                                (host, iso(now), body, "network", rep["time"]))
                    self.last_accept[host] = mono
            finally:
                con.close()

        if status == "pending":
            return 202, {"status": "pending"}
        return 200, {"status": "ok"}

    def process_usb_report(self, raw):
        """Import one report file from a USB stick.

        Returns (result, message); result is one of
        "imported", "pending", "duplicate", "rejected".
        """
        try:
            host, payload, mac, given_hash, rep = validate_usb_file(raw)
        except Invalid as e:
            return "rejected", f"invalid file: {e}"
        now = utcnow()
        try:
            client_time = parse_iso(rep["time"]).astimezone(dt.timezone.utc)
        except ValueError:
            return "rejected", "invalid report time"
        # The report's own time decides staleness, but never a time in the future
        effective = min(client_time, now)

        with self.write_lock:
            con = self.db()
            try:
                with con:
                    row = con.execute("SELECT * FROM clients WHERE host=?", (host,)).fetchone()
                    if row is None:
                        if given_hash is None:
                            add_event(con, "usb_unknown_host", host, None, "no token hash in file")
                            return "rejected", ("unknown host and the file has no token hash "
                                                "(was the host forgotten? the next bundle lets it register)")
                        key_hex = given_hash
                    else:
                        if row["status"] == "revoked":
                            add_event(con, "revoked_report", host, None, "via USB")
                            return "rejected", "host is revoked"
                        key_hex = row["token_hash"]

                    expected = hmac.new(bytes.fromhex(key_hex), payload, hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(expected, mac):
                        add_event(con, "usb_hmac_mismatch", host, None)
                        return "rejected", "signature (HMAC) does not match this host's token"

                    if row is None:
                        n = con.execute("SELECT COUNT(*) FROM clients WHERE status='pending'").fetchone()[0]
                        if n >= self.max_pending:
                            add_event(con, "pending_limit", host, None, "via USB")
                            return "rejected", "too many pending hosts"
                        con.execute(
                            "INSERT INTO clients (host, token_hash, status, syncthing_id, first_seen) "
                            "VALUES (?,?,?,?,?)",
                            (host, key_hex, "pending", rep.get("syncthing_id"), iso(now)))
                        add_event(con, "new_client", host, None, "registered as pending via USB")
                        status = "pending"
                    else:
                        status = row["status"]
                        dup = con.execute("SELECT 1 FROM reports WHERE host=? AND source='usb' AND client_time=?",
                                          (host, rep["time"])).fetchone()
                        if dup:
                            return "duplicate", "already imported"
                        sid = rep.get("syncthing_id")
                        if sid and row["syncthing_id"] and sid != row["syncthing_id"]:
                            add_event(con, "syncthing_id_changed", host, None,
                                      f"reported {sid}, pinned {row['syncthing_id']} (via USB)")
                        elif sid and not row["syncthing_id"]:
                            con.execute("UPDATE clients SET syncthing_id=? WHERE host=?", (sid, host))

                    body = json.dumps(rep, separators=(",", ":"))
                    con.execute("INSERT INTO reports (host, received_at, report, source, client_time) "
                                "VALUES (?,?,?,?,?)", (host, iso(now), body, "usb", rep["time"]))
                    current = None if row is None else row["last_report_at"]
                    if current is None or effective > parse_iso(current):
                        con.execute("UPDATE clients SET last_report_at=?, last_report=?, last_source='usb' "
                                    "WHERE host=?", (iso(effective), body, host))
            finally:
                con.close()
        if status == "pending":
            return "pending", "registered, waiting for approval"
        return "imported", f"report from {rep['time']}"

    # ---- evaluating clients -----------------------------------------------

    def client_views(self):
        con = self.db()
        try:
            rows = con.execute("SELECT * FROM clients ORDER BY host").fetchall()
        finally:
            con.close()
        st = self.poller.snapshot() if self.poller else {}
        now = utcnow()
        views = []
        for r in rows:
            rep = json.loads(r["last_report"]) if r["last_report"] else None
            flags = []
            if r["status"] == "pending":
                flags.append("PENDING")
            elif r["status"] == "revoked":
                flags.append("REVOKED")

            age_h = None
            if r["last_report_at"]:
                age_h = (now - parse_iso(r["last_report_at"])).total_seconds() / 3600
            via_usb = r["last_source"] == "usb"
            limit_h = self.offline_stale_hours if via_usb else self.stale_hours
            if age_h is None or age_h > limit_h:
                flags.append("STALE")

            pkg_ok, pkg_failed, missing = 0, [], []
            if rep:
                d = rep.get("defender")
                if (d is None or d["sig_age_days"] > self.max_sig_age or not d["realtime"]):
                    flags.append("AV")
                if self.min_build and _build_tuple(rep["windows_build"]) < _build_tuple(self.min_build):
                    flags.append("OS")
                results = {}
                for p in rep.get("packages", []):
                    results[p["id"]] = p["result"]
                pkg_ok = sum(1 for v in results.values() if v == "ok")
                pkg_failed = sorted(k for k, v in results.items() if v == "failed")
                missing = [x for x in self.required_packages if results.get(x) != "ok"]
                if pkg_failed:
                    flags.append("FAILED")
                if missing:
                    flags.append("MISSING")
                folders = rep.get("folders", [])
                if any(f["need_files"] > 0 or f["state"] == "error" for f in folders):
                    flags.append("SYNC")
                if any(f["local_changes"] > 0 for f in folders):
                    flags.append("TAMPER")

            sync = st.get(r["syncthing_id"]) if r["syncthing_id"] else None
            if sync and sync["completion"] < 100 and "SYNC" not in flags:
                flags.append("SYNC")

            views.append({
                "host": r["host"],
                "status": r["status"],
                "state": "OK" if not flags else "PROBLEM",
                "flags": flags,
                "first_seen": r["first_seen"],
                "last_report_at": r["last_report_at"],
                "report_age_hours": round(age_h, 1) if age_h is not None else None,
                "last_ip": r["last_ip"],
                "last_source": r["last_source"],
                "bundle_sequence": rep.get("bundle_sequence") if rep else None,
                "syncthing_id": r["syncthing_id"],
                "packages_ok": pkg_ok,
                "packages_failed": pkg_failed,
                "packages_missing": missing,
                "server_sync": sync,
                "report": rep,
            })
        views.sort(key=lambda v: (v["state"] == "OK", v["host"]))
        return views

    def summary(self, views):
        return {
            "generated_at": iso(utcnow()),
            "total": len(views),
            "ok": sum(1 for v in views if v["state"] == "OK"),
            "problems": sum(1 for v in views if v["state"] != "OK"),
            "pending": sum(1 for v in views if v["status"] == "pending"),
            "policy": {
                "stale_hours": self.stale_hours,
                "offline_stale_days": self.offline_stale_hours // 24,
                "max_sig_age_days": self.max_sig_age,
                "min_windows_build": self.min_build,
                "required_packages": self.required_packages,
            },
            "syncthing": self.poller.status() if self.poller else {"enabled": False},
        }

    # ---- housekeeping ------------------------------------------------------

    def prune(self):
        con = self.db()
        try:
            with con:
                rcut = iso(utcnow() - dt.timedelta(days=self.keep_reports_days))
                ecut = iso(utcnow() - dt.timedelta(days=self.keep_events_days))
                a = con.execute("DELETE FROM reports WHERE received_at < ?", (rcut,)).rowcount
                b = con.execute("DELETE FROM events WHERE at < ?", (ecut,)).rowcount
            if a or b:
                log.info("pruned %d old reports and %d old events", a, b)
        finally:
            con.close()


def _build_tuple(s):
    return tuple(int(x) for x in s.split("."))


# --------------------------------------------------------------------------
# Syncthing poller (server-side view of each client's sync state)
# --------------------------------------------------------------------------

class SyncthingPoller(threading.Thread):
    def __init__(self, app, stop):
        super().__init__(daemon=True, name="syncthing-poller")
        self.app, self.stop = app, stop
        self._lock = threading.Lock()
        self._snap, self._updated, self._error = {}, None, None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _key(self):
        with open(self.app.st_key_file, encoding="utf-8") as f:
            return f.read().strip()

    def _get(self, key, path):
        req = urllib.request.Request(self.app.st_url + path, headers={"X-API-Key": key})
        with self._opener.open(req, timeout=self.app.st_timeout) as resp:
            return json.loads(resp.read(5_000_000))

    def poll(self):
        key = self._key()
        conns = self._get(key, "/rest/system/connections").get("connections", {})
        stats = self._get(key, "/rest/stats/device")
        con = self.app.db()
        try:
            ids = [r[0] for r in con.execute(
                "SELECT syncthing_id FROM clients WHERE syncthing_id IS NOT NULL")]
        finally:
            con.close()
        snap = {}
        for sid in ids:
            c = self._get(key, "/rest/db/completion?device=" + urllib.parse.quote(sid))
            snap[sid] = {
                "completion": round(float(c.get("completion", 0)), 1),
                "need_items": int(c.get("needItems", 0)),
                "need_bytes": int(c.get("needBytes", 0)),
                "connected": bool(conns.get(sid, {}).get("connected", False)),
                "last_seen": stats.get(sid, {}).get("lastSeen"),
            }
        with self._lock:
            self._snap, self._updated, self._error = snap, iso(utcnow()), None

    def run(self):
        while not self.stop.is_set():
            try:
                self.poll()
            except Exception as e:  # keep running whatever happens
                log.warning("syncthing poll failed: %s", e)
                with self._lock:
                    self._error = str(e)
            self.stop.wait(self.app.st_poll)

    def snapshot(self):
        with self._lock:
            return dict(self._snap)

    def status(self):
        with self._lock:
            return {"enabled": True, "updated": self._updated, "error": self._error}


# --------------------------------------------------------------------------
# HTTP handlers
# --------------------------------------------------------------------------

class BaseHandler(BaseHTTPRequestHandler):
    server_version = "statusd"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = 10

    @property
    def app(self):
        return self.server.app

    def client_ip(self):
        peer = self.client_address[0]
        if self.app.trust_proxy and peer in ("127.0.0.1", "::1"):
            real = self.headers.get("X-Real-IP", "")
            if re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", real):
                return real
        return peer

    def log_message(self, fmt, *args):
        log.info("%s %s", self.client_ip(), fmt % args)

    def send_body(self, code, ctype, body, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj):
        self.send_body(code, "application/json", json.dumps(obj, indent=1).encode("utf-8"))

    def not_found(self):
        self.send_json(404, {"error": "not found"})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = not_found


class ClientHandler(BaseHandler):
    """Wi-Fi side (through nginx): accepts POST /status only."""

    def do_POST(self):
        if self.path != "/status":
            return self.not_found()
        if self.headers.get("Transfer-Encoding"):
            return self.send_json(411, {"error": "length required"})
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self.send_json(415, {"error": "expected application/json"})
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.send_json(411, {"error": "length required"})
        if n <= 0 or n > MAX_BODY:
            return self.send_json(413, {"error": "too large"})
        raw = self.rfile.read(n)
        if len(raw) != n:
            return self.send_json(400, {"error": "incomplete body"})
        code, obj = self.app.process_report(raw, self.client_ip())
        self.send_json(code, obj)


class AdminHandler(BaseHandler):
    """Localhost-only: overview page and JSON API for the supervisor system."""

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/":
            views = self.app.client_views()
            body = render_html(self.app.summary(views), views).encode("utf-8")
            return self.send_body(200, "text/html; charset=utf-8", body, {
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                "Refresh": "300",
            })
        if path == "/api/clients.json":
            views = self.app.client_views()
            return self.send_json(200, {"summary": self.app.summary(views), "clients": views})
        if path == "/api/events.json":
            con = self.app.db()
            try:
                rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 500").fetchall()
            finally:
                con.close()
            return self.send_json(200, [dict(r) for r in rows])
        if path == "/healthz":
            return self.send_json(200, {"status": "ok", "version": VERSION})
        return self.not_found()

    do_HEAD = do_GET


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, app):
        self.app = app
        super().__init__(addr, handler)


# --------------------------------------------------------------------------
# HTML overview
# --------------------------------------------------------------------------

FLAG_HELP = {
    "PENDING": "waiting for approval",
    "REVOKED": "revoked",
    "STALE": "no recent report (network: stale_hours, USB clients: offline_stale_days)",
    "AV": "Defender definitions old / real-time off / missing",
    "OS": "Windows build below minimum",
    "FAILED": "a package failed to install",
    "MISSING": "required package not installed",
    "SYNC": "content not fully synced",
    "TAMPER": "local changes in synced content",
}

CSS = """
body{font-family:system-ui,Segoe UI,sans-serif;margin:1.5rem;color:#222}
h1{font-size:1.3rem;margin:0 0 .3rem}
.meta{color:#666;font-size:.85rem;margin-bottom:1rem}
.cards{display:flex;gap:1rem;margin-bottom:1rem}
.card{border:1px solid #ddd;border-radius:6px;padding:.6rem 1rem;min-width:7rem}
.card b{display:block;font-size:1.5rem}
table{border-collapse:collapse;width:100%;font-size:.85rem}
th,td{border-bottom:1px solid #eee;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f6f6;position:sticky;top:0}
tr.bad td:first-child{border-left:4px solid #c62828}
tr.ok td:first-child{border-left:4px solid #2e7d32}
.flag{display:inline-block;background:#fdecea;color:#a31515;border-radius:3px;padding:0 .35rem;margin:0 .2rem .1rem 0;font-size:.75rem}
.okf{background:#e8f5e9;color:#1b5e20}
.small{color:#666;font-size:.75rem}
"""


def _age(hours):
    if hours is None:
        return "never"
    if hours < 1:
        return f"{int(hours * 60)} min ago"
    if hours < 48:
        return f"{hours:.0f} h ago"
    return f"{hours / 24:.0f} days ago"


def render_html(summary, views):
    e = html.escape
    pol = summary["policy"]
    st = summary["syncthing"]
    out = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        "<title>Update status</title><style>", CSS, "</style></head><body>",
        "<h1>Update status</h1>",
        f"<div class='meta'>Generated {e(summary['generated_at'])} &middot; "
        f"stale after {pol['stale_hours']} h ({pol['offline_stale_days']} days for USB clients) &middot; max definition age {pol['max_sig_age_days']} days",
    ]
    if pol["min_windows_build"]:
        out.append(f" &middot; min Windows build {e(pol['min_windows_build'])}")
    if pol["required_packages"]:
        out.append(" &middot; required: " + e(", ".join(pol["required_packages"])))
    if st.get("enabled"):
        out.append(f" &middot; Syncthing polled {e(str(st.get('updated') or 'not yet'))}")
        if st.get("error"):
            out.append(f" <span class='flag'>Syncthing error: {e(st['error'])}</span>")
    out.append("</div><div class='cards'>")
    for label, key in (("Clients", "total"), ("OK", "ok"), ("Problems", "problems"), ("Pending", "pending")):
        out.append(f"<div class='card'>{label}<b>{summary[key]}</b></div>")
    out.append("</div><table><tr><th>Host</th><th>Status</th><th>Last report</th>"
               "<th>Windows</th><th>Defender</th><th>Packages</th><th>Sync</th><th>IP</th></tr>")
    for v in views:
        rep = v["report"] or {}
        cls = "ok" if v["state"] == "OK" else "bad"
        if v["flags"]:
            status = "".join(f"<span class='flag' title='{e(FLAG_HELP.get(f, f))}'>{e(f)}</span>" for f in v["flags"])
        else:
            status = "<span class='flag okf'>OK</span>"
        d = rep.get("defender")
        defender = (f"{e(d['sig_version'])}<div class='small'>{d['sig_age_days']} days old"
                    f"{'' if d['realtime'] else ', real-time OFF'}</div>") if d else "&ndash;"
        pk = f"{v['packages_ok']} ok"
        if v["packages_failed"]:
            pk += "<div class='small'>failed: " + e(", ".join(v["packages_failed"])) + "</div>"
        if v["packages_missing"]:
            pk += "<div class='small'>missing: " + e(", ".join(v["packages_missing"])) + "</div>"
        sync_parts = []
        for f in rep.get("folders", []):
            s = f"{e(f['id'])}: {e(f['state'])}"
            if f["need_files"]:
                s += f", {f['need_files']} files to go"
            if f["local_changes"]:
                s += f", {f['local_changes']} local changes"
            sync_parts.append(s)
        if v["server_sync"]:
            ss = v["server_sync"]
            sync_parts.append(f"server: {ss['completion']} %{' (connected)' if ss['connected'] else ''}")
        sync = "<br>".join(sync_parts) or "&ndash;"
        via = ""
        if v["last_source"] == "usb":
            via = "<div class='small'>via USB</div>"
        if v["bundle_sequence"]:
            via += f"<div class='small'>bundle {v['bundle_sequence']}</div>"
        out.append(
            f"<tr class='{cls}'><td><b>{e(v['host'])}</b><div class='small'>{e(v['status'])}</div></td>"
            f"<td>{status}</td><td>{e(_age(v['report_age_hours']))}{via}</td>"
            f"<td>{e(rep.get('windows_build', '–'))}</td><td>{defender}</td><td>{pk}</td>"
            f"<td>{sync}</td><td>{e(v['last_ip'] or '–')}</td></tr>")
    out.append("</table></body></html>")
    return "".join(out)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_serve(app):
    db_init(app.db_path)
    app.prune()
    stop = threading.Event()

    def _stop(*_):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    if app.st_enabled:
        app.poller = SyncthingPoller(app, stop)
        app.poller.start()

    servers = [Server(app.client_listen, ClientHandler, app),
               Server(app.admin_listen, AdminHandler, app)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    log.info("statusd %s: clients on %s:%d, admin on %s:%d",
             VERSION, *app.client_listen, *app.admin_listen)

    last_prune = time.monotonic()
    while not stop.wait(1):
        if time.monotonic() - last_prune > 6 * 3600:
            try:
                app.prune()
            except Exception as e:
                log.warning("prune failed: %s", e)
            last_prune = time.monotonic()
    log.info("shutting down")
    for s in servers:
        s.shutdown()
        s.server_close()


def cmd_list(app, pending_only):
    views = app.client_views()
    if pending_only:
        views = [v for v in views if v["status"] == "pending"]
    if not views:
        print("no clients")
        return
    print(f"{'HOST':<16}{'STATUS':<10}{'LAST REPORT':<16}{'VIA':<9}{'IP':<16}FLAGS")
    for v in sorted(views, key=lambda v: v["host"]):
        print(f"{v['host']:<16}{v['status']:<10}{_age(v['report_age_hours']):<16}"
              f"{(v['last_source'] or '-'):<9}{(v['last_ip'] or '-'):<16}{' '.join(v['flags']) or 'OK'}")
    s = app.summary(views)
    print(f"\n{s['total']} clients, {s['ok']} OK, {s['problems']} with problems, {s['pending']} pending")


def _hosts_arg(hosts):
    out = []
    for h in hosts:
        if not RE_HOST.fullmatch(h):
            sys.exit(f"invalid host name: {h}")
        out.append(h.upper())
    return out


def cmd_set_status(app, hosts, all_pending, action):
    con = app.db()
    try:
        with con:
            if all_pending:
                hosts = [r[0] for r in con.execute("SELECT host FROM clients WHERE status='pending'")]
            for h in hosts:
                row = con.execute("SELECT status FROM clients WHERE host=?", (h,)).fetchone()
                if row is None:
                    print(f"{h}: unknown host")
                    continue
                if action == "approve":
                    if row["status"] != "pending":
                        print(f"{h}: is {row['status']}, only pending hosts can be approved "
                              f"(use 'forget' so it registers again)")
                        continue
                    con.execute("UPDATE clients SET status='approved', approved_at=? WHERE host=?",
                                (iso(utcnow()), h))
                elif action == "revoke":
                    con.execute("UPDATE clients SET status='revoked' WHERE host=?", (h,))
                elif action == "forget":
                    con.execute("DELETE FROM clients WHERE host=?", (h,))
                    con.execute("DELETE FROM reports WHERE host=?", (h,))
                add_event(con, action, h, None, "via command line")
                print(f"{h}: {action}d" if action != "forget" else f"{h}: forgotten")
    finally:
        con.close()


def cmd_import_reports(app, directory):
    if not os.path.isdir(directory):
        sys.exit(f"not a directory: {directory}")
    counts = {"imported": 0, "pending": 0, "duplicate": 0, "rejected": 0}
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not name.lower().endswith(".json") or os.path.islink(path) or not os.path.isfile(path):
            continue
        if os.path.getsize(path) > MAX_USB_FILE:
            result, msg = "rejected", "file too large"
        else:
            with open(path, "rb") as f:
                result, msg = app.process_usb_report(f.read())
        counts[result] += 1
        if result != "duplicate":
            print(f"{result:<10}{name}: {msg}")
    print(f"\n{counts['imported']} imported, {counts['pending']} new (pending approval), "
          f"{counts['duplicate']} already imported, {counts['rejected']} rejected")
    if counts["pending"]:
        print("Approve new hosts with:  statusd.py approve HOST...  (see 'statusd.py list --pending')")
    if counts["rejected"]:
        sys.exit(1)


def cmd_events(app, limit):
    con = app.db()
    try:
        rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        con.close()
    for r in reversed(rows):
        print(f"{r['at']}  {r['kind']:<22}{(r['host'] or '-'):<16}{(r['ip'] or '-'):<16}{r['detail'] or ''}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Status receiver for offline update clients")
    ap.add_argument("--config", help=f"config file (default {DEFAULT_CONFIG})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the HTTP services")
    p = sub.add_parser("list", help="list clients")
    p.add_argument("--pending", action="store_true", help="only pending clients")
    for name, helptext in (("approve", "approve pending clients"),
                           ("revoke", "stop accepting reports from clients"),
                           ("forget", "delete clients so they can register again")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("hosts", nargs="*")
        if name == "approve":
            p.add_argument("--all-pending", action="store_true")
    p = sub.add_parser("import-reports", help="import client reports from a USB stick")
    p.add_argument("directory", help="the stick's report folder, e.g. /mnt/usb/UPDATE/reports")
    p = sub.add_parser("events", help="show security/audit events")
    p.add_argument("--limit", type=int, default=50)
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        app = App(load_config(args.config))
    except ValueError as e:
        sys.exit(f"statusd: config error: {e}")

    if args.cmd == "serve":
        cmd_serve(app)
        return
    db_init(app.db_path)
    if args.cmd == "list":
        cmd_list(app, args.pending)
    elif args.cmd in ("approve", "revoke", "forget"):
        all_pending = getattr(args, "all_pending", False)
        if not args.hosts and not all_pending:
            sys.exit("give one or more host names" + (" or --all-pending" if args.cmd == "approve" else ""))
        cmd_set_status(app, _hosts_arg(args.hosts), all_pending, args.cmd)
    elif args.cmd == "import-reports":
        cmd_import_reports(app, args.directory)
    elif args.cmd == "events":
        cmd_events(app, args.limit)


if __name__ == "__main__":
    main()
