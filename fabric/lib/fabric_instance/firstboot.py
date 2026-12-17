"""First boot of a Fabric instance on Omarchy: from the seed to a paired, beating instance.

Each step leaves a done-marker, so the unit's restart resumes where it stopped. The journal records the step and its
state, never a value. Steps that depend on Omarchy's own tools (agent CLIs, the default agent) run only when the tool
is present, so the same layer works on a desktop install, a server edition and a test root.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import urllib.error
import urllib.request
import shutil
import subprocess
from pathlib import Path
from typing import Callable, List, Optional

from . import beacon as beacon_mod
from . import pairing
from .core import (DeviceKey, LayerError, Paths, append_jsonl, iso, load_seed, locate_seed, read_json, utcnow,
                   validate_seed, write_json)
from .door import Door

STEPS = ("seed", "identity", "hostname", "ssh", "agents", "pair", "beacon", "done")


METADATA_URLS_FILE = "usr/share/fabric-instance/metadata-urls"
LINK_LOCAL = re.compile(r"^http://(169\.254\.169\.254|\[fd00:ec2::254\]|127\.0\.0\.1(:\d+)?)/")


def fetch_metadata_seed(paths: Paths, timeout: float = 5.0) -> Optional[dict]:
    """A provider without cloud-init hands the seed over as the VM's user data on the link-local metadata service.
    The image lists the URLs to try (one per line); only link-local metadata addresses are read, and only a JSON
    document whose schema is the seed's counts. Nothing read is printed."""
    listing = paths.root / METADATA_URLS_FILE
    if not listing.is_file():
        return None
    for url in [u.strip() for u in listing.read_text(encoding="utf-8").splitlines() if u.strip()]:
        if not LINK_LOCAL.match(url):
            continue
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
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
                 max_wait_s: float = 600.0, consent: Optional[Callable[[dict], bool]] = None):
        self.paths = paths
        self.runner = runner or Runner()
        self._door = door
        self.sleep = sleep
        self.now = now
        self.max_wait_s = max_wait_s
        self.seed: Optional[dict] = None
        # Local mode needs the person at the machine to accept the binding before the ack: interactively through
        # `fabric-instance pair`, or unattended by a `consent` file they placed. Cloud mode needs none (the order fixed it).
        self.consent = consent or (lambda grant: (self.paths.state / "consent").exists())

    # -- bookkeeping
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
            doc = fetch_metadata_seed(self.paths)
            if doc is None:
                raise LayerError("no_seed", "no fabric-node-seed.json in /etc/fabric-instance, on a cidata drive or in "
                                            "the cloud's metadata user data")
            problems = validate_seed(doc, self.now())
            if problems:
                raise LayerError("seed_invalid", "; ".join(problems))
            write_json(self.paths.seed_copy, doc)
            return
        seed = load_seed(src, self.now())
        write_json(self.paths.seed_copy, seed)
        if src == self.paths.etc_seed:
            src.unlink()  # cloud-init's copy: the provisioning secret must not stay outside the 0700 state folder

    def step_identity(self) -> None:
        self.key()
        if self.paths.generic_marker.exists():
            # A machine made from a generic image: a fresh machine-id and SSH host keys, never the build VM's.
            mid = self.paths.root / "etc/machine-id"
            if mid.exists():
                mid.write_text("", encoding="utf-8")
            if self.runner.which("systemd-machine-id-setup"):
                self.runner.run(["systemd-machine-id-setup"], check=False)
            for key in (self.paths.root / "etc/ssh").glob("ssh_host_*"):
                key.unlink()
            if self.runner.which("ssh-keygen"):
                self.runner.run(["ssh-keygen", "-A"], check=False)
            self.paths.generic_marker.unlink()

    def step_hostname(self) -> None:
        host = self.seed.get("hostname")
        if host:
            (self.paths.root / "etc").mkdir(parents=True, exist_ok=True)
            (self.paths.root / "etc/hostname").write_text(host + "\n", encoding="utf-8")
            if self.runner.which("hostnamectl") and str(self.paths.root) == "/":
                self.runner.run(["hostnamectl", "hostname", host], check=False)

    def step_ssh(self) -> None:
        keys = (self.seed.get("ssh") or {}).get("authorizedKeys") or []
        if not keys:
            return
        user = os.environ.get("FABRIC_INSTANCE_USER", "fabric")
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
        os.chmod(ssh_dir, 0o700)
        os.chmod(ak, 0o600)
        if str(self.paths.root) == "/":
            self.runner.run(["chown", "-R", f"{user}:{user}", str(ssh_dir)], check=False)
            if self.runner.which("systemctl"):
                self.runner.run(["systemctl", "enable", "--now", "sshd.service"], check=False)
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
        failed = [a for a in agents if self.runner.run([tool, a], check=False) != 0]
        if failed:
            self.log("agents", "partial", "failed: " + ",".join(failed))

    def step_pair(self) -> None:
        if read_json(self.paths.instance):
            return
        key = self.key()
        if not read_json(self.paths.pending):
            digest_file = self.paths.root / "usr/share/fabric-instance/image-manifest.digest"
            digest = digest_file.read_text(encoding="utf-8").strip() if digest_file.is_file() else None
            pairing.start(self.paths, self.seed, self.door(), key, now=self.now(), image_digest=digest or None)
        kw = {"max_wait_s": self.max_wait_s, "now": self.now}
        if self.sleep is not None:
            kw["sleep"] = self.sleep
        kw["consent"] = self.consent
        # A denied or expired request removes its pending file, so the unit's next run asks again with a new code.
        pairing.finish(self.paths, self.seed, self.door(), key, **kw)
        seed = read_json(self.paths.seed_copy)
        if seed and "provisioningSecret" in (seed.get("pairing") or {}):
            seed["pairing"].pop("provisioningSecret", None)  # single use: the door dropped its hash at the claim
            write_json(self.paths.seed_copy, seed)

    def step_beacon(self) -> None:
        beacon_mod.send(self.paths, self.key(), door=self.door())
        cad = int((read_json(self.paths.instance) or {}).get("cadenceSeconds") or 300)
        dropin = self.paths.root / "etc/systemd/system/fabric-instance-beacon.timer.d/10-cadence.conf"
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text(f"[Timer]\nOnUnitActiveSec={cad}s\n", encoding="utf-8")
        if self.runner.which("systemctl") and str(self.paths.root) == "/":
            self.runner.run(["systemctl", "daemon-reload"], check=False)
            self.runner.run(["systemctl", "enable", "--now", "fabric-instance-beacon.timer"], check=False)

    def step_done(self) -> None:
        if self.runner.which("systemctl") and str(self.paths.root) == "/":
            self.runner.run(["systemctl", "disable", "fabric-instance-firstboot.service"], check=False)

    # -- the run
    def run(self) -> dict:
        results = {}
        if self.done("done"):
            return {"state": "done", "steps": {s: "done" for s in STEPS}}
        if self.done("seed"):
            self.seed = read_json(self.paths.seed_copy)
        for step in STEPS:
            if self.done(step):
                results[step] = "done"
                continue
            try:
                getattr(self, "step_" + step)()
                if step == "seed":
                    self.seed = read_json(self.paths.seed_copy)
            except LayerError as exc:
                self.log(step, "failed", exc.code)
                results[step] = "failed:" + exc.code
                return {"state": "failed", "at_step": step, "code": exc.code, "steps": results}
            self.mark(step)
            self.log(step, "done")
            results[step] = "done"
        return {"state": "done", "steps": results}
