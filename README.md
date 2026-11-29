# Update distribution and status reporting

This package lets the clients receive updates and report their status in two ways:

- **Network:** content comes through Syncthing, and every night each client sends a small status report over HTTPS.
- **USB (offline):** the server writes a signed bundle to a USB stick. The stick is carried to the client, which verifies the bundle, applies only the differences and writes its status report back to the stick. The reports are imported when the stick returns to the server.

Both kinds of report end up on the same overview page and in the same JSON feed for the supervisor system.

```
NETWORK
Windows client ──HTTPS POST /status──► nginx :8443 ──► statusd :8081 ─► SQLite
(Send-Status.ps1, nightly)             (TLS, 4 KB, rate limit)          ▲
                                                                        │
USB                                                                     │
Server: make-bundle.py ──► USB stick ──► client: Import-Update.ps1      │
        (signed manifest)    UPDATE\      verify → stage → scan → apply │
                             content\     writes reports\<HOST>-*.json  │
Server: statusd.py import-reports ◄── USB stick ◄───────────────────────┘

Admin PC ──SSH tunnel──► statusd :8082 (127.0.0.1): overview page + JSON API
```

## Files

| File | Where it goes |
|---|---|
| `server/statusd.py` | `/opt/statusd/statusd.py` (status receiver, overview page, report import) |
| `server/statusd.ini` | `/etc/statusd/statusd.ini` |
| `server/statusd.service` | `/etc/systemd/system/statusd.service` |
| `server/nginx-statusd.conf` | `/etc/nginx/conf.d/statusd.conf` |
| `server/make-bundle.py` | `/opt/statusd/make-bundle.py` (writes USB bundles) |
| `server/bundle.ini` | `/etc/update-bundle/bundle.ini` |
| `server/stctl.py` | `/opt/statusd/stctl.py` (sets up and manages the server's Syncthing) |
| `server/sync.ini` | `/etc/update-sync/sync.ini` |
| `server/syncthing-server.service` | `/etc/systemd/system/syncthing-server.service` |
| `server/stctl-sync.service`, `stctl-sync.timer` | `/etc/systemd/system/` (shares folders with approved clients every 5 min) |
| `client/Send-Status.ps1` | installed to `C:\ProgramData\StatusReporter` |
| `client/Import-Update.ps1` | installed to `C:\ProgramData\StatusReporter` |
| `client/Install-Syncthing.ps1` | run once on the master, before cloning |
| `client/Start-Syncthing.ps1` | installed to `C:\ProgramData\SyncthingSetup` (runs Syncthing at start-up) |
| `client/Install-StatusReporter.ps1` | run once on the master, before cloning |

---

## 1. Software required on the Ubuntu 26.04 server

The Python scripts use **only the Python standard library**, so nothing is installed with `pip`. Ubuntu 26.04 ships Python 3.14, and the scripts need Python 3.9 or later.

| Package | Needed for | Installed by default? |
|---|---|---|
| `python3` | statusd.py, make-bundle.py | Yes |
| `openssl` | Signing bundles, creating certificates | Yes |
| `nginx` | TLS front end for client reports | No |
| `syncthing` | Network content distribution (in the *universe* repository) | No |
| `nftables` | Firewall | Usually; install if missing |
| `exfatprogs` | Formatting USB sticks as exFAT (`mkfs.exfat`) | No |
| `sqlite3` | Optional: inspecting the database by hand | No |
| `clamav` | Optional: `stctl.py publish --scan` | No |

The server has no internet access, so download the packages on an internet-connected PC running **the same Ubuntu release and architecture**, preferably a fresh install:

```bash
# On the internet-connected Ubuntu 26.04 PC
sudo apt-get update
sudo apt-get install --download-only -y nginx syncthing nftables exfatprogs sqlite3 clamav
mkdir debs && cp /var/cache/apt/archives/*.deb debs/
# carry debs/ to the server (scan it on the scanning station first), then on the server:
sudo apt install ./debs/*.deb
```

The download also fetches the packages these depend on. Use the same method later for security updates to the server itself.

---

## 2. Server setup

```bash
# Service user and folders
sudo useradd --system --no-create-home --shell /usr/sbin/nologin statusd
sudo install -d -m 0755 /opt/statusd
sudo install -m 0755 statusd.py make-bundle.py /opt/statusd/
sudo install -d -m 0750 -g statusd /etc/statusd
sudo install -m 0640 -g statusd statusd.ini /etc/statusd/statusd.ini
sudo install -d -m 0700 /etc/update-bundle /var/lib/update-bundle
sudo install -m 0600 bundle.ini /etc/update-bundle/bundle.ini
```

### TLS certificate (network reports)

Clients pin this certificate's fingerprint, so a self-signed certificate is fine and nothing has to be added to the Windows trust store.

```bash
sudo install -d -m 0750 /etc/statusd/tls
sudo openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout /etc/statusd/tls/server.key -out /etc/statusd/tls/server.crt \
  -subj "/CN=updsrv" -addext "subjectAltName=IP:192.168.50.1"
sudo chmod 0600 /etc/statusd/tls/server.key
# The fingerprint the clients need (-ServerCertSha256):
openssl x509 -in /etc/statusd/tls/server.crt -noout -fingerprint -sha256
```

### Bundle signing key (USB bundles)

This is a **separate** key pair. The private key never leaves the server and must never be put on a stick. The certificate goes into the master image.

```bash
sudo openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout /etc/update-bundle/signing.key -out /etc/update-bundle/signing.crt \
  -subj "/CN=Update bundle signing"
sudo chmod 0600 /etc/update-bundle/signing.key
# Copy signing.crt (the public part only) to the master as bundle-signing.crt
```

You can protect the key with a passphrase by leaving out `-nodes`. `make-bundle.py` then asks for it each time it signs.

### nginx, systemd and firewall

```bash
sudo rm -f /etc/nginx/sites-enabled/default
sudo cp nginx-statusd.conf /etc/nginx/conf.d/statusd.conf   # edit the listen address first
sudo nginx -t && sudo systemctl reload nginx

sudo cp statusd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now statusd
journalctl -u statusd -f
```

Example `/etc/nftables.conf`:

```
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ip saddr 192.168.50.0/24 tcp dport { 8443, 22000 } accept   # clients: status + Syncthing
    ip saddr 10.0.0.0/24     tcp dport { 22, 22000 } accept     # admin network: SSH + the master's Syncthing
  }
}
```

### Content folders

Content folders are set up together with Syncthing (next section). `bundle.ini` must list the same **live** folders as `sync.ini`, so the network and USB paths deliver exactly the same content.

---

## 2b. Syncthing

### How the folders flow

```
Master PC                         Ubuntu server                              150 clients
D:\Docs ──Send Only──► stage-docs-main ──publish──► docs-main ──Send Only──► D:\Docs (Receive Only)
          (stage-<id>)  /srv/sync-staging/docs-main   /srv/sync/docs-main      (<id>)
```

- **Master to staging.** The master sends its content folders to the server's *staging* folders, which are shared with the master only.
- **Publishing.** `stctl.py publish` copies staging into the *live* folders. That is the one deliberate step between "the master changed something" and "150 clients receive it". It refuses to publish while the master is offline or still sending.
- **Live to clients.** The live folders are Send Only, so the server ignores anything a client might try to send back. The clients are Receive Only.
- **Who gets the content.** A client receives the live folders only after its host has been **approved in statusd**. The client reports its Syncthing device ID in its status report, and `stctl-sync.timer` adds approved hosts to Syncthing every 5 minutes. Revoking or forgetting a host removes it from Syncthing too.
- **No exposure on the PCs.** Every PC connects out to the server. Nothing listens on the PCs' network interfaces, discovery, relays and NAT are off, and nothing is sent to the internet.

### Server setup

```bash
sudo useradd --system --home-dir /var/lib/syncthing --shell /usr/sbin/nologin syncthing
sudo install -d -m 0755 /etc/update-sync
sudo install -m 0644 sync.ini /etc/update-sync/sync.ini            # edit folders and listen address
sudo install -m 0755 stctl.py /opt/statusd/stctl.py
sudo install -d -o syncthing -g syncthing -m 0750 /srv/sync /srv/sync-staging

sudo cp syncthing-server.service stctl-sync.service stctl-sync.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl disable --now syncthing@syncthing.service 2>/dev/null || true   # the package's own unit isn't used
sudo systemctl enable --now syncthing-server.service

# Options, GUI password, folders. Prints the server's device ID and a GUI password:
sudo python3 /opt/statusd/stctl.py setup
```

`setup` can be re-run at any time, for example after adding folders. It never removes clients.

The make-bundle tool reads the live folders. Set `[folders]` in `bundle.ini` to the same paths as `[folders]` in `sync.ini` (`/srv/sync/...`).

### Master setup (Windows, elevated PowerShell)

1. Download the Syncthing Windows zip (`syncthing-windows-amd64-v….zip`) from the official GitHub releases on an internet-connected PC. Check its checksum, scan it, and carry `syncthing.exe` to the master. Use the same major version as the server; Ubuntu 26.04 ships 1.29.x.

2. Install Syncthing on the master:
   ```powershell
   .\Install-Syncthing.ps1 -SyncthingExe .\syncthing.exe `
       -ServerDeviceId 'SERVER-DEVICE-ID-FROM-stctl-setup' `
       -ClientServerAddress 'tcp://192.168.50.1:22000' `
       -MasterServerAddress 'tcp://10.0.0.5:22000' `
       -Folders @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }
   ```
   - `-ClientServerAddress` is the server's address on the client Wi-Fi.
   - `-MasterServerAddress` is its address on the admin network, if the master is connected there.
   - `-Folders` maps each folder id to the same local path on the master and on the clients.

   The script prints the **master's device ID**.

3. Put the master's device ID in `/etc/update-sync/sync.ini` under `[master] device_id`. Then run `sudo python3 /opt/statusd/stctl.py setup` again, so the staging folders are shared with the master.

4. Install the status reporter, which picks up `C:\ProgramData\Syncthing\config.xml` automatically, so clients report their device IDs:
   ```powershell
   .\Install-StatusReporter.ps1 -ServerUrl https://192.168.50.1:8443 -ServerCertSha256 '...' `
       -BundleCert .\bundle-signing.crt `
       -ContentTargets @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }
   ```

5. Take the master image.

**On each clone:** after it has been renamed and restarted, `Start-Syncthing.ps1` sees that the Syncthing identity belongs to another computer. It deletes it and creates a new one, and the clone runs as a *client*. That is because only the computer named in `master_hostname` (the master's name at installation) acts as the master.

About 15 minutes after start-up, the clone's status report brings its device ID to statusd. Once you approve the host, the clone receives the content within 5 minutes.

`Start-Syncthing.ps1` re-applies the configuration at every start, so manual changes in the Syncthing GUI on a PC don't last. To change folders, edit `C:\ProgramData\SyncthingSetup\sync-config.json` on the master before imaging, or on a single PC, and restart it.

### Publishing an update

1. Install or update the application and content on the master.
2. Wait until the master's Syncthing has sent everything. `stctl.py status` shows the master connected and the staging folder idle.
3. Publish:
   ```bash
   sudo python3 /opt/statusd/stctl.py publish docs-main          # or --all
   sudo python3 /opt/statusd/stctl.py publish --all --scan       # scan with ClamAV first
   ```
4. Clients receive the changes, and the overview page shows `SYNC` until they're done.
5. For machines updated by USB, write a new bundle (section 3).

Other commands:

```bash
sudo python3 /opt/statusd/stctl.py status                  # folders, devices, connections, completion
sudo python3 /opt/statusd/stctl.py sync-devices --dry-run  # what the timer would change
sudo python3 /opt/statusd/stctl.py show-id
```

The server's Syncthing GUI listens on 127.0.0.1 only. Open it through an SSH tunnel (`ssh -L 8384:127.0.0.1:8384 admin@updsrv`, then `http://localhost:8384`) with the password `setup` printed.

Logs:
- **Server:** `journalctl -u syncthing-server -u stctl-sync`
- **PCs:** `C:\ProgramData\Syncthing\setup.log` and `syncthing.log`

## 3. USB workflow

### Preparing a stick (once per stick)

Format the stick as **exFAT** (FAT32 can't hold files over 4 GB) with the volume label `UPDATES`. The clients look for that label.

```bash
lsblk                                   # find the stick, e.g. /dev/sdb
sudo mkfs.exfat -L UPDATES /dev/sdb1
```

Register each stick's serial number in Defender Device Control or your USB policy, so that only your update sticks are accepted by the clients.

### Each round, on the server

```bash
sudo mount -o fmask=0022,dmask=0022 /dev/sdb1 /mnt/usb

# 1. Import the reports the stick brought back from the clients
sudo -u statusd python3 /opt/statusd/statusd.py import-reports /mnt/usb/UPDATE/reports

# 2. Approve clients that registered for the first time through USB
sudo -u statusd python3 /opt/statusd/statusd.py list --pending
sudo -u statusd python3 /opt/statusd/statusd.py approve MAINT-101 MAINT-102

# 3. Write the current bundle (only changed files are copied) and clear the imported reports
sudo python3 /opt/statusd/make-bundle.py --clear-reports /mnt/usb

sudo umount /mnt/usb
```

`make-bundle.py` options:
- `--dry-run` shows what would be copied and deleted, without writing anything.
- `--verify` re-hashes the files already on the stick instead of trusting their size and time.

Importing the same report twice is harmless, because duplicates are recognised.

### What happens on the client

The scheduled task `\Updates\UsbImport` runs as SYSTEM every two minutes, so the technician doesn't need administrator rights. When a stick labelled `UPDATES` is present, it:

1. **Checks the signature.** The manifest's signature is checked against `bundle-signing.crt` on the PC. If it fails, nothing is changed.
2. **Refuses old bundles.** A bundle older than the one already applied is refused, so a stick can't roll a machine back.
3. **Copies and checks changed files.** Only files that differ from the local copy are copied, into a local staging folder. Each copy's SHA-256 must match the manifest.
4. **Scans with Defender.** Microsoft Defender scans the staged files, and any detection stops the import.
5. **Puts the files in place.** They keep their original modification times, so Syncthing sees them as identical to the server's copy. Files no longer in the bundle are deleted, but only inside the mapped folders, and never Syncthing's own files.
6. **Writes a status report** to `UPDATE\reports` on the stick.

Users get pop-up messages when the import starts and finishes ("you can remove the stick"), and when it is rejected. Log: `C:\ProgramData\UpdateAgent\usb-import.log`.

If files are in use (a documentation program has them open), the import is recorded as incomplete and retried the next time the stick is inserted.

A technician with administrator rights can also run it by hand:

```powershell
powershell -ExecutionPolicy Bypass -File C:\ProgramData\StatusReporter\Import-Update.ps1            # find the stick
powershell -ExecutionPolicy Bypass -File C:\ProgramData\StatusReporter\Import-Update.ps1 -BundlePath E:\UPDATE -FullVerify
```

The **mass-delete guard** stops the import if a bundle would delete more than half of the files in a local folder, which usually means a wrong folder mapping. Use `-AllowMassDelete` if the deletion is intended.

### How USB reports are protected

The token never leaves the client. USB reports are signed with an HMAC whose key is the SHA-256 of the token, a value the server already stores.

The first report from a host the server has never seen also includes that hash, so the host can register and appear as pending. That only happens when the host isn't on the bundle's list of registered hosts. Once a host is registered, its reports on the stick contain nothing that would let anyone forge reports for it.

---

## 4. Client installation (on the master, before cloning)

Copy the `client` folder and `bundle-signing.crt` to the master, then run this in an elevated PowerShell:

```powershell
# Network and USB
.\Install-StatusReporter.ps1 -ServerUrl https://192.168.50.1:8443 -ServerCertSha256 '12:AB:...:EF' `
    -SyncthingConfig 'C:\ProgramData\Syncthing\config.xml' `
    -BundleCert .\bundle-signing.crt `
    -ContentTargets @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }

# USB only
.\Install-StatusReporter.ps1 -BundleCert .\bundle-signing.crt `
    -ContentTargets @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }

# Check what would be reported
powershell -ExecutionPolicy Bypass -File C:\ProgramData\StatusReporter\Send-Status.ps1 -DryRun
```

| Parameter | Meaning |
|---|---|
| `-ContentTargets` | Maps bundle folder ids to local folders. Folders that aren't mapped are ignored. Drive roots and the Windows folder are refused. |
| `-UsbLabel` | Volume label of the update sticks (default `UPDATES`). |
| `-ScanWithDefender $false` | Skip the Defender scan, e.g. if another antivirus is used. |
| `-NotifyUsers $false` | No pop-up messages. |
| `-SyncthingConfig` | Path to the client's Syncthing `config.xml`, used to read folder status. Leave it empty if the client has no Syncthing. |

- **Cloning:** The token is bound to the computer name, so each renamed clone creates its own. Clones *must* have unique names.
- **Package results:** `Send-Status.ps1` reads `C:\ProgramData\UpdateAgent\results.json`, written by the update agent that installs packages from the `packages` folder. Its format is a JSON array of `{"id": "docapp-4.2.1", "result": "ok", "code": 0, "time": "2026-11-26T03:05:10+01:00"}`, where `result` is one of `ok`, `failed`, `pending` or `skipped`.

---

## 5. Daily administration

### Overview page

The overview page and the JSON API listen only on 127.0.0.1. Open them through an SSH tunnel from the admin PC:

```bash
ssh -L 8082:127.0.0.1:8082 admin@updsrv
# then browse to http://localhost:8082/
```

Each problem shows as a flag:

| Flag | Meaning |
|---|---|
| `PENDING` | New client waiting for approval |
| `REVOKED` | Reports from this client are refused |
| `STALE` | No report within `stale_hours`, or within `offline_stale_days` for clients last seen through USB |
| `AV` | Defender definitions too old, real-time protection off, or Defender status missing |
| `OS` | Windows build below `min_windows_build` |
| `FAILED` | A package failed to install |
| `MISSING` | A package in `required_packages` isn't installed successfully |
| `SYNC` | Content not fully synced |
| `TAMPER` | Files in a Syncthing Receive Only folder were changed locally |

The page also shows whether each client last reported through the network or USB, and which bundle it last applied. Set `required_packages` and `min_windows_build` in `statusd.ini` with each update, then run `systemctl restart statusd`.

### Commands

Run these as the service user, e.g. `sudo -u statusd python3 /opt/statusd/statusd.py <command>`:

```bash
statusd.py list [--pending]          # clients, how they last reported, and their flags
statusd.py approve HOST... | --all-pending
statusd.py revoke HOST...            # refuse further reports (machine stolen or compromised)
statusd.py forget HOST...            # delete; the client registers again
statusd.py import-reports DIR        # import USB reports
statusd.py events --limit 100        # audit log
```

Events worth investigating:
- **`token_mismatch` / `usb_hmac_mismatch`:** a report for an existing host with the wrong token. It can be a re-imaged machine (fix with `forget` and then `approve`) or an attempt to impersonate a client.
- **`usb_unknown_host`:** a USB report from a host the server doesn't know, without a token hash. That happens after `forget`. The host registers itself with its next report, written from a newer bundle.

### Supervisor system

These endpoints are on the admin port:

| Endpoint | Content |
|---|---|
| `GET /api/clients.json` | Summary plus every client, with flags, `last_source` and `bundle_sequence` |
| `GET /api/events.json` | The latest 500 audit events |
| `GET /healthz` | Liveness check |

Never expose them on the client Wi-Fi.

### Syncthing completion (optional)

To show how far each client has synced as seen from the server, set `enabled = yes` in the `[syncthing]` section of `statusd.ini`. Then copy the server's Syncthing API key, which is in its config.xml, to a file statusd can read:

```bash
sudo install -m 0640 -g statusd /dev/null /etc/statusd/syncthing.apikey
sudo grep -oP '(?<=<apikey>)[^<]+' /var/lib/syncthing/config.xml | sudo tee /etc/statusd/syncthing.apikey >/dev/null
sudo systemctl restart statusd
```

---

## 6. Security notes and limitations

- **The stick is untrusted.** Signature, hashes, sequence number and the Defender scan are all checked before anything is changed. The import script is part of the master image and is never run from the stick. Never enable AutoRun.
- **Separate keys.** The TLS key (network) and the signing key (bundles) are different. If the signing key is ever lost or exposed, make a new pair and roll the new `bundle-signing.crt` out to all clients. Until then, the old key could sign bundles the clients accept.
- **Network exposure.** Clients can reach only nginx and the single `POST /status` endpoint. All reports, network or USB, are at most 4 KB of JSON, checked against a fixed schema and stored as data only.
- **Service sandbox.** The systemd unit runs statusd as an unprivileged user that can only talk to localhost.
- **Path lengths.** Paths longer than about 260 characters on the client may fail, and `make-bundle.py` warns about them.
- **Syncthing trust follows statusd approval.** An unknown device that connects to the server only shows up as "pending" in Syncthing and receives nothing. Approve hosts in statusd only after checking them.
- **Test before rollout.** The PowerShell scripts were written for Windows PowerShell 5.1 on Windows 11 but couldn't be run in the environment where they were written. Test the full cycle on one or two machines first, including a deliberately modified stick, which must be rejected.
