"""First boot of a Fabric instance on Omarchy: from the seed to a paired, beating instance.

Each step leaves a done-marker, so the unit's restart resumes where it stopped. The journal records the step and its
state, never a value. Steps that depend on Omarchy's own tools (agent CLIs, the default agent) run only when the tool
is present, so the same layer works on a desktop install, a server edition and a test root.
"""
from __future__ import annotations

import datetime as _dt
import fcntl
import hashlib
import json
import os
import pwd
import re
import urllib.error
import urllib.request
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, List, Optional

from . import beacon as beacon_mod
from . import pairing
from .core import (DeviceKey, LayerError, Paths, _secret_file, append_jsonl, iso, load_seed, locate_seed, read_json,
                   utcnow, validate_seed, write_json)
from .door import NO_REDIRECT, Door

# hostname before request: the door shows the request's hostname next to the code, so it is the seed's, not the image's
STEPS = ("identity", "seed", "hostname", "request", "datavolume", "ssh", "agents", "pair", "beacon", "done")
# A person's own machine changes nothing for the seed (SSH keys, sshd, firewall, agents) before they consented
LOCAL_STEPS = ("identity", "seed", "hostname", "request", "pair", "datavolume", "ssh", "agents", "beacon", "done")
INSTANCE_USER = "instance-user.json"  # in the state folder: the person `pair` ran for (the unit has no sudo user)
ORIGIN = "origin.json"  # in the state folder: {"image": true} when this disk was a generalised image


def steps_for(seed: Optional[dict]) -> tuple:
    return LOCAL_STEPS if (seed or {}).get("mode") == "local" else STEPS
REQUEST_RETRY_S = (5, 10, 20, 30, 30, 30)  # the early cloud request: about two minutes of retries
SSHD_DROPIN = "etc/ssh/sshd_config.d/05-fabric-instance.conf"
SSHD_HARDENING = ("# Fabric instance: SSH by key only (written by fabric-instance first boot)\n"
                  "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n"
                  "AuthenticationMethods publickey\n")
SSHD_EXPECT = ("passwordauthentication no", "kbdinteractiveauthentication no", "permitrootlogin no",
               "authenticationmethods publickey")


METADATA_URLS_FILE = "usr/share/fabric-instance/metadata-urls"
LINK_LOCAL = re.compile(r"^http://(169\.254\.169\.254|\[fd00:ec2::254\])/")
LOOPBACK_TEST = re.compile(r"^http://127\.0\.0\.1(:\d+)?/")  # only with FABRIC_INSTANCE_TEST_METADATA=1 (tests)



def fetch_metadata_seed(paths: Paths, timeout: float = 5.0) -> Optional[dict]:
    """A provider without cloud-init hands the seed over as the VM's user data on the link-local metadata service.
    The image lists the URLs to try (one per line); only link-local metadata addresses are read, and only a JSON
    document whose schema is the seed's counts. Nothing read is printed."""
    listing = paths.root / METADATA_URLS_FILE
    if not listing.is_file():
        return None
    for url in [u.strip() for u in listing.read_text(encoding="utf-8").splitlines()
                if u.strip() and not u.lstrip().startswith("#")]:
        if not (LINK_LOCAL.match(url) or (LOOPBACK_TEST.match(url)
                                           and os.environ.get("FABRIC_INSTANCE_TEST_METADATA") == "1")):
            continue
        try:
            with NO_REDIRECT.open(url, timeout=timeout) as resp:
                doc = json.loads(resp.read(65536).decode("utf-8"))
        except (OSError, ValueError, urllib.error.URLError):
            continue
        if isinstance(doc, dict) and doc.get("schema") == "fabric-node-seed/2":
            return doc
    return None


class Runner:
    """Runs system commands; tests replace it. Arguments never carry a secret."""

    def __init__(self, dry: bool = False):
        self.dry = dry
        self.calls: List[list] = []

    def which(self, name: str) -> Optional[str]:
        return shutil.which(name)

    def output(self, argv: list) -> str:
        """A command's standard output (empty on failure); for short answers such as a package name."""
        self.calls.append(list(argv))
        if self.dry:
            return ""
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return r.stdout if r.returncode == 0 else ""

    def run(self, argv: list, check: bool = True) -> int:
        self.calls.append(list(argv))
        if self.dry:
            return 0
        rc = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        if check and rc != 0:
            raise LayerError("command_failed", f"{argv[0]} exited {rc}")
        return rc


class Firstboot:
    def __init__(self, paths: Paths, runner: Optional[Runner] = None, door: Optional[Door] = None,
                 sleep: Optional[Callable[[float], None]] = None, now: Callable[[], _dt.datetime] = utcnow,
                 max_wait_s: float = 600.0, consent: Optional[Callable[[dict], bool]] = None,
                 announce: Optional[Callable[[str], None]] = None):
        self.announce = announce  # `fabric-instance pair` prints the code and the account here as soon as known
        self.paths = paths
        self.runner = runner or Runner()
        self._door = door
        self.sleep = sleep
        self.now = now
        self.max_wait_s = max_wait_s
        self.seed: Optional[dict] = None
        # Local mode needs the person at the machine to accept the binding before the ack: interactively through
        # `fabric-instance pair`, or unattended by a `consent` file they placed. Cloud mode needs none (the order fixed it).
        self.consent = consent or self._consent_file

    def _consent_file(self, grant: dict) -> Optional[bool]:
        """An unattended local consent the person gave with `fabric-instance consent` after the machine named the
        account: it holds for that grant only (pairing.finish uses it up), so a consent never carries over to a later
        request or to an account the person did not see."""
        try:
            given = read_json(self.paths.state / pairing.CONSENT)
        except LayerError:
            given = None  # an old or broken consent file accepts nothing
        if isinstance(given, dict) and given.get("grantId") == grant.get("grantId"):
            return True
        return None  # not answered for this grant: the unit keeps waiting, it never refuses for the person

    # -- bookkeeping
    def instance_user(self) -> str:
        """The user the seed's SSH keys and agents are for: the person `pair` recorded (a person's own machine, also
        when the unit finishes later), else FABRIC_INSTANCE_USER (the image's unit drop-in), else `fabric`."""
        try:
            rec = read_json(self.paths.state / INSTANCE_USER) or {}
        except LayerError:
            rec = {}
        user = rec.get("user") if isinstance(rec.get("user"), str) else None
        return user or os.environ.get("FABRIC_INSTANCE_USER") or "fabric"

    def live(self) -> bool:
        """True on the machine itself; under another root (tests, an image build's target) nothing system-wide runs."""
        return str(self.paths.root) == "/"

    def done(self, step: str) -> bool:
        return (self.paths.steps / step).exists()

    def mark(self, step: str) -> None:
        self.paths.steps.mkdir(parents=True, exist_ok=True)
        (self.paths.steps / step).write_text(iso(self.now()) + "\n", encoding="utf-8")

    def log(self, step: str, state: str, code: str = "") -> None:
        row = {"at": iso(self.now()), "step": step, "state": state}
        if code:
            row["code"] = code
        append_jsonl(self.paths.journal, row)

    def key(self) -> DeviceKey:
        return DeviceKey.load_or_create(self.paths.device_key, self.paths.kem_key)

    def door(self) -> Door:
        if self._door is None:
            self._door = Door(self.seed["pairing"]["platformUrl"], self.key())
        return self._door

    # -- steps
    def step_seed(self) -> None:
        src = locate_seed(self.paths)
        if src is None:
            # a run cut after the copy was made and the outside copy removed, before this step was marked: resume
            copy = read_json(self.paths.seed_copy)
            if isinstance(copy, dict) and not validate_seed(copy, self.now()):
                return
        label = self.paths.root / "dev/disk/by-label/cidata"
        if src is None and label.exists() and self.live():
            # the seed drive appeared after the cidata unit's one-time check: mount it now, read-only
            target = self.paths.run_dir / "private" / "cidata"
            target.mkdir(parents=True, exist_ok=True)
            os.chmod(target.parent, 0o700)
            self.runner.run(["mount", "-o", "ro,nosuid,nodev,noexec", str(label), str(target)], check=False)
            src = locate_seed(self.paths)
        if src is None:
            doc = fetch_metadata_seed(self.paths)
            if doc is None:
                raise LayerError("no_seed", "no fabric-node-seed.json in /etc/fabric-instance, on a cidata drive or in "
                                            "the cloud's metadata user data")
            problems = validate_seed(doc, self.now())
            if problems:
                raise LayerError("seed_invalid", "; ".join(problems))
            self._refuse_cloud_seed_on_own_machine(doc)
            write_json(self.paths.seed_copy, doc)
            return
        seed = load_seed(src, self.now())
        self._refuse_cloud_seed_on_own_machine(seed)
        write_json(self.paths.seed_copy, seed)
        if src == self.paths.etc_seed:
            src.unlink()  # cloud-init's copy: the provisioning secret must not stay outside the 0700 state folder

    def _refuse_cloud_seed_on_own_machine(self, seed: dict) -> None:
        """A cloud seed binds with nobody asked, so only a VM made from our image takes one; a person's own machine
        (no image origin) takes a local seed, which needs their code and consent, from a drive or a metadata answer."""
        if seed.get("mode") == "cloud" and not (read_json(self.paths.state / ORIGIN) or {}).get("image"):
            raise LayerError("cloud_seed_refused", "a cloud seed is taken only by a VM made from the Fabric image")

    def step_identity(self) -> None:
        """Runs first, before any seed is read: a clone of a generic image never keeps the build VM's identity, even
        when its seed is missing or bad. `generalise` emptied /etc/machine-id and removed the SSH host keys and left the
        build's machine-id digest in the marker; systemd and sshd make new ones at boot, and this step makes sure."""
        self.key()
        if not self.paths.generic_marker.exists():
            return
        # Kept before the marker goes: a cloud seed is taken only by a disk that was one of our images
        write_json(self.paths.state / ORIGIN, {"image": True, "at": iso(self.now())})
        build_mid = self.paths.generic_marker.read_text(encoding="utf-8").strip().partition(" ")[2]
        mid = self.paths.root / "etc/machine-id"
        current = mid.read_text(encoding="utf-8").strip() if mid.exists() else ""
        if not build_mid or not current or current == "uninitialized" \
                or hashlib.sha256(current.encode()).hexdigest() == build_mid:
            mid.parent.mkdir(parents=True, exist_ok=True)
            mid.write_text("", encoding="utf-8")
            if self.runner.which("systemd-machine-id-setup"):
                self.runner.run(["systemd-machine-id-setup"], check=False)
        if not build_mid:  # a marker without the build's digest: the build's host keys may still be here
            for key in (self.paths.root / "etc/ssh").glob("ssh_host_*"):
                key.unlink()
        if self.runner.which("ssh-keygen"):  # makes only the host keys that are missing
            self.runner.run(["ssh-keygen", "-A"], check=False)
        if self.runner.which("systemctl") and self.live():
            # a running sshd keeps serving the key it loaded; restart it on the new keys
            self.runner.run(["systemctl", "try-restart", "sshd.service"], check=False)
        self.paths.generic_marker.unlink()

    def step_datavolume(self) -> None:
        """The per-VM encrypted data volume (LUKS2) where instance state, boards, the memory cache and agent work live.

        A generic image's root is the same in every copy, so it is no confidentiality boundary; this volume is. Its key
        is 64 random bytes made on this machine, held only in a 0600 file under /run (tmpfs) while the volume is made,
        enrolled into the machine's TPM2 for unattended unlock at reboot, then destroyed: no copy on disk, in the image,
        at the door or in a log. Without a TPM2 (or cryptsetup) the volume is deferred: the instance still pairs and
        beats, and the beacon names the failing check `disk-encrypted`, so no customer content is placed on it.
        A cloud VM always gets the volume; a local machine (whose Omarchy disk is already encrypted) only on request.
        """
        dv = self.seed.get("dataVolume")
        if dv is None and self.seed.get("mode") != "cloud":
            return
        dv = dv or {}
        record = self.paths.state / "data-volume.json"
        if (read_json(record) or {}).get("state") == "encrypted":
            return
        missing = [t for t in ("cryptsetup", "systemd-cryptenroll", "mkfs.btrfs") if not self.runner.which(t)]
        tpm = (self.paths.root / "dev/tpmrm0").exists()
        if missing or not tpm:
            reason = "no-tpm2" if not missing else "missing:" + ",".join(missing)
            write_json(record, {"state": "deferred", "reason": reason, "at": iso(self.now())})
            self.log("datavolume", "deferred", reason)
            return
        target = dv.get("device") or "/var/lib/fabric-data.img"
        mount = self.paths.state / "data"
        prior = read_json(record) or {}
        ours = prior.get("state") == "formatting" and prior.get("target") == target  # a run cut while making it
        if dv.get("device") and not ours and not self._device_is_blank(dv["device"]):
            # a seed never formats a disk that holds anything: a signature, a partition table or a mount
            write_json(record, {"state": "deferred", "reason": "device-not-blank", "at": iso(self.now())})
            self.log("datavolume", "deferred", "device-not-blank")
            return
        keyfile = self.paths.run_dir / "private" / "data-volume.key"
        if keyfile.exists():  # a key left by an interrupted run opens nothing: the volume is made again below
            keyfile.unlink()
        r = self.runner.run
        # A run killed after `cryptsetup open` leaves the mapping open, and every later format or open would fail.
        r(["cryptsetup", "close", "fabric-data"], check=False)
        # Recorded before the format: a run cut after it finds a LUKS header it wrote itself, and makes the volume again
        write_json(record, {"state": "formatting", "target": target, "at": iso(self.now())})
        try:
            _secret_file(keyfile, 64)  # 64 random bytes, 0600 in a 0700 folder on tmpfs
            if not dv.get("device"):
                r(["fallocate", "-l", f"{int(dv.get('sizeGb', 8))}G", target])
            r(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode", "--key-file", str(keyfile), target])
            r(["systemd-cryptenroll", "--unlock-key-file", str(keyfile), "--tpm2-device", "auto",
               "--tpm2-pcrs", "7", target])
            r(["cryptsetup", "open", "--key-file", str(keyfile), target, "fabric-data"])
            r(["mkfs.btrfs", "-q", "-L", "fabric-data", "/dev/mapper/fabric-data"])
        except LayerError as exc:
            # The documented fallback holds for every failure, not only a missing TPM2: defer, keep pairing.
            r(["cryptsetup", "close", "fabric-data"], check=False)
            if not dv.get("device"):  # the image file this run made holds nothing yet: it does not stay on the root
                img = self.paths.root / target.lstrip("/")
                if img.is_file():
                    img.unlink()
            write_json(record, {"state": "deferred", "reason": "setup-failed", "at": iso(self.now())})
            self.log("datavolume", "deferred", "setup-failed:" + exc.code)
            return
        finally:
            if keyfile.exists():
                with open(keyfile, "r+b") as fh:
                    fh.write(b"\0" * 64)
                keyfile.unlink()
        etc = self.paths.root / "etc"
        etc.mkdir(parents=True, exist_ok=True)
        # A device is named by its LUKS UUID: kernel names such as /dev/vdb can change between boots.
        uuid = self.runner.output(["blkid", "-s", "UUID", "-o", "value", target]).strip() if dv.get("device") else ""
        source = f"UUID={uuid}" if re.match(r"^[0-9a-fA-F-]{36}\Z", uuid) else target
        lines = {"crypttab": f"fabric-data {source} none luks,tpm2-device=auto,nofail",
                 "fstab": "/dev/mapper/fabric-data /var/lib/fabric-instance/data btrfs noatime,compress=zstd:1,nofail 0 0"}
        for name, line in lines.items():
            f = etc / name
            have = f.read_text(encoding="utf-8").splitlines(keepends=True) if f.exists() else []
            # one fabric-data line: a run cut after writing it and before `encrypted` formats again (a new UUID)
            keep = [ln for ln in have if not ln.split() or ln.split()[0] not in ("fabric-data", "/dev/mapper/fabric-data")]
            if keep + [line + "\n"] != have:
                f.write_text("".join(keep) + line + "\n", encoding="utf-8")
        mount.mkdir(parents=True, exist_ok=True)
        os.chmod(mount, 0o700)
        self.runner.run(["mount", "/var/lib/fabric-instance/data"], check=False)
        # Encrypted is reported only when the volume is really mounted where the state lives.
        if self.runner.run(["mountpoint", "-q", "/var/lib/fabric-instance/data"], check=False) != 0:
            write_json(record, {"state": "deferred", "reason": "not-mounted", "at": iso(self.now())})
            self.log("datavolume", "deferred", "not-mounted")
            return
        write_json(record, {"state": "encrypted", "target": target, "unlock": "tpm2", "at": iso(self.now())})

    def _device_is_blank(self, device: str) -> bool:
        mounts = self.paths.root / "proc/mounts"
        if mounts.is_file() and any(line.split()[0].startswith(device)
                                    for line in mounts.read_text(encoding="utf-8").splitlines() if line.split()):
            return False
        # blkid -p exits 2 when it finds no signature (no filesystem, LUKS header or partition table) on the device
        return self.runner.run(["blkid", "-p", device], check=False) == 2

    def step_hostname(self) -> None:
        """A cloud VM takes the seed's name; a person's own machine keeps the name they gave it."""
        host = self.seed.get("hostname")
        if host and self.seed.get("mode") == "cloud":
            (self.paths.root / "etc").mkdir(parents=True, exist_ok=True)
            (self.paths.root / "etc/hostname").write_text(host + "\n", encoding="utf-8")
            os.chmod(self.paths.root / "etc/hostname", 0o644)  # the unit's umask is 0077
            if self.runner.which("hostnamectl") and self.live():
                self.runner.run(["hostnamectl", "hostname", host], check=False)

    def step_ssh(self) -> None:
        keys = (self.seed.get("ssh") or {}).get("authorizedKeys") or []
        if not keys:
            return
        user = self.instance_user()
        if self.live():
            try:
                pwd.getpwnam(user)
            except KeyError:
                self.log("ssh", "skipped", "no-such-user")  # never a root-owned home for a user that does not exist
                return
        # Keys only, whatever the image's sshd defaults are: sshd takes the first value it reads and reads the
        # drop-ins in name order, so 05- comes before Omarchy's 10-omarchy-hardening.conf and Arch's main file. The
        # seed's keys go in only after the effective settings say keys only, so a sshd that would still take passwords
        # never gains them.
        dropin = self.paths.root / SSHD_DROPIN
        dropin.parent.mkdir(parents=True, exist_ok=True)
        if not dropin.is_file() or dropin.read_text(encoding="utf-8") != SSHD_HARDENING:
            dropin.write_text(SSHD_HARDENING, encoding="utf-8")
        os.chmod(dropin, 0o644)
        if self.live() and self.runner.which("sshd"):
            if self.runner.which("ssh-keygen"):  # sshd -T needs host keys; this makes only the missing ones
                self.runner.run(["ssh-keygen", "-A"], check=False)
            effective = self.runner.output(["sshd", "-T"]).lower()
            if not all(line in effective.splitlines() for line in SSHD_EXPECT):
                self.log("ssh", "skipped", "keys-only-unverified")  # no keys added, sshd left as it was
                return
        home = self.paths.root / "home" / user
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        ak = ssh_dir / "authorized_keys"
        have = ak.read_text(encoding="utf-8").splitlines() if ak.exists() else []
        add = [k for k in keys if k not in have]
        if add:
            with open(ak, "a", encoding="utf-8") as fh:
                for k in add:
                    fh.write(k + "\n")
            rec = self.paths.state / "ssh-keys-added.json"  # what `generalise` takes out again
            write_json(rec, {"user": user, "keys": sorted(set((read_json(rec) or {}).get("keys", []) + add))})
        os.chmod(ssh_dir, 0o700)
        os.chmod(ak, 0o600)
        if self.live():
            self.runner.run(["chown", "-R", f"{user}:{user}", str(ssh_dir)], check=False)
            if self.runner.which("systemctl"):
                self.runner.run(["systemctl", "enable", "sshd.service"], check=False)
                # a sshd already running reads the keys-only drop-in only when reloaded
                self.runner.run(["systemctl", "reload-or-restart", "sshd.service"], check=False)
            if self.runner.which("ufw"):
                self.runner.run(["ufw", "allow", "ssh"], check=False)

    def step_agents(self) -> None:
        """Omarchy ships every coding agent as a package: install the ones the seed names, best effort."""
        tool = self.runner.which("omarchy-install-ai-cli")
        agents = self.seed.get("agents") or []
        if not agents:
            return
        if not tool:
            self.log("agents", "skipped", "omarchy-install-ai-cli absent")
            return
        # The package goes in as root; the per-user parts (the account dispatcher, the launcher, the shared agent
        # instructions link) are Omarchy's per-user scripts and run as the instance user in that user's home.
        user = self.instance_user()
        home = f"/home/{user}"
        try:
            pwd.getpwnam(user)
            has_user = self.live()
        except KeyError:
            has_user = False
        omarchy_path = next((p for p in ("/usr/share/omarchy", f"{home}/.local/share/omarchy")
                             if os.path.isdir(p)), "/usr/share/omarchy")
        as_user = ["runuser", "-u", user, "--", "env", f"HOME={home}", f"USER={user}", f"OMARCHY_PATH={omarchy_path}",
                   "PATH=/usr/local/bin:/usr/bin:/bin"]
        failed = []
        packages = {}
        for a in agents:
            if self.runner.which("omarchy-agent-cpu-supported") and \
                    self.runner.run(["omarchy-agent-cpu-supported", a], check=False) != 0:
                failed.append(a)
                continue
            package = self.runner.output([tool, "--package", a]).strip()
            if package:
                packages[a] = package
            else:
                failed.append(a)
        # One transaction, as Omarchy's own omarchy-pkg-add does it: no system upgrade here, that is `omarchy update`
        # (snapshot first, migrations; design D7). A clone whose package lists are too old to install from records the
        # agents as failed, and the beacon's `agents-installed` check names it; nothing retries the install by itself
        # yet (the person or the update path installs them).
        if packages and self.runner.run(["pacman", "-S", "--noconfirm", "--needed", "--", *packages.values()],
                                        check=False) != 0:
            failed.extend(packages)
            packages = {}
        for a in packages:
            if has_user:
                for cmd in (["omarchy-agent-account-dispatch", a], ["omarchy-agent-integrate-herdr", a],
                            ["omarchy-agent-launcher", a], ["omarchy-agent-instructions", a]):
                    if self.runner.which(cmd[0]):
                        self.runner.run(as_user + cmd, check=False)
        default = self.seed.get("defaultAgent")
        if has_user and default in packages and self.runner.which("omarchy-default-agent"):
            # --select sets the default without opening the agent (plain use would exec it from a system unit)
            self.runner.run(as_user + ["omarchy-default-agent", "--select", default], check=False)
        rec = self.paths.state / "agents.json"
        write_json(rec, {"installed": sorted(packages), "failed": sorted(set(failed)), "at": iso(self.now())})
        if failed:
            self.log("agents", "partial", "failed: " + ",".join(sorted(set(failed))))
        if not has_user:
            self.log("agents", "partial", "per-user setup skipped: no such user")

    def _start_pairing(self) -> None:
        digest_file = self.paths.root / "usr/share/fabric-instance/image-manifest.digest"
        digest = digest_file.read_text(encoding="utf-8").strip() if digest_file.is_file() else None
        pairing.start(self.paths, self.seed, self.door(), self.key(), now=self.now(), image_digest=digest or None,
                      announce=self.announce)

    def step_request(self) -> None:
        """A cloud VM sends its pairing request before the slow steps: the door accepts a cloud request only within 30
        minutes of the VM going active, and a miss is final. Best effort: the pair step sends it if this could not."""
        if self.seed.get("mode") != "cloud" or read_json(self.paths.instance) or read_json(self.paths.pending) \
                or read_json(self.paths.state / pairing.CLOUD_FAILED):
            return
        # A door that cannot be reached yet (DNS or the route not up right after network-online) is tried again for
        # about two minutes before the slow steps; a request whose answer was lost is adopted by the retry (the door
        # answers a cloud key's live pairing).
        for attempt, delay in enumerate(REQUEST_RETRY_S + (None,)):
            try:
                self._start_pairing()
                return
            except LayerError as exc:
                if exc.code != "door_unreachable" or delay is None \
                        or read_json(self.paths.state / pairing.CLOUD_FAILED):
                    self.log("request", "deferred", exc.code)
                    return
                self.log("request", "retry", exc.code)
                (self.sleep or time.sleep)(delay)

    def step_pair(self) -> None:
        if read_json(self.paths.instance):
            # a crash after the record and before the clean-up leaves no secret, pending pairing or shown code behind
            pairing.drop_secret(self.paths)
            if self.paths.pending.exists():
                self.paths.pending.unlink()
            pairing.clear_code(self.paths)
            return
        failed = read_json(self.paths.state / pairing.CLOUD_FAILED)
        if failed:  # refused for good: never resend the provisioning secret
            raise LayerError("cloud_claim_failed", str(failed.get("code") or "refused"))
        key = self.key()
        if not read_json(self.paths.pending):
            self._start_pairing()
        kw = {"max_wait_s": self.max_wait_s, "now": self.now}
        if self.sleep is not None:
            kw["sleep"] = self.sleep
        kw["consent"] = self.consent
        kw["announce"] = self.announce
        # A denied or expired request removes its pending file, so the unit's next run asks again with a new code.
        pairing.finish(self.paths, self.seed, self.door(), key, **kw)
        pairing.drop_secret(self.paths)  # single use: the door dropped its hash at the claim

    def step_beacon(self) -> None:
        beacon_mod.send(self.paths, self.key(), door=self.door())
        beacon_mod.write_cadence(self.paths, int((read_json(self.paths.instance) or {}).get("cadenceSeconds") or 300))
        if self.runner.which("systemctl") and self.live():
            self.runner.run(["systemctl", "daemon-reload"], check=False)
            self.runner.run(["systemctl", "enable", "--now", "fabric-instance-beacon.timer"], check=False)

    def step_done(self) -> None:
        if self.runner.which("systemctl") and self.live():
            self.runner.run(["systemctl", "disable", "fabric-instance-firstboot.service"], check=False)

    # -- the run
    def run(self) -> dict:
        """One run at a time: `fabric-instance pair` and the unit share the keys and the pending pairing."""
        self.paths.state.mkdir(parents=True, exist_ok=True)
        lock = open(self.paths.state / "firstboot.lock", "a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            return {"state": "failed", "at_step": None, "code": "busy", "steps": {}}
        try:
            return self._run()
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    def _run(self) -> dict:
        results = {}
        if self.done("done"):
            return {"state": "done", "steps": {s: "done" for s in STEPS}}
        try:
            if self.done("seed"):
                self.seed = read_json(self.paths.seed_copy)
        except LayerError as exc:
            self.log("seed", "failed", exc.code)
            return {"state": "failed", "at_step": "seed", "code": exc.code, "steps": results}
        try:
            read_json(self.paths.pending)
        except LayerError:
            # A cut-off pending pairing holds nothing that cannot be asked again: it is kept aside, never read again,
            # and the pairing starts over as after any lost request (a local machine with new keys, since the door
            # uses a key for one pairing only; a cloud VM with its pinned key, whose live pairing the door answers).
            self.paths.pending.replace(self.paths.pending.with_name(self.paths.pending.name + ".corrupt"))
            if self.seed:
                pairing._abandon(self.paths, self.seed, "state_corrupt")
            self.log("pair", "reset", "state_corrupt")
        order = steps_for(self.seed)
        i = 0
        while i < len(order):
            step = order[i]
            i += 1
            if self.done(step):
                results[step] = "done"
                continue
            try:
                getattr(self, "step_" + step)()
                if step == "seed":
                    self.seed = read_json(self.paths.seed_copy)
                    order = steps_for(self.seed)  # the seed's mode decides the order of the rest
            except LayerError as exc:
                self.log(step, "failed", exc.code)
                results[step] = "failed:" + exc.code
                return {"state": "failed", "at_step": step, "code": exc.code, "steps": results}
            except OSError as exc:  # a file or folder the step needs: a named failure, never a traceback
                code = "os_error:" + (type(exc).__name__)
                self.log(step, "failed", code)
                results[step] = "failed:" + code
                return {"state": "failed", "at_step": step, "code": code, "steps": results}
            self.mark(step)
            self.log(step, "done")
            results[step] = "done"
        return {"state": "done", "steps": results}
