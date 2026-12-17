"""The signed health beacon a paired instance sends on its cadence (instance-beacon/1).

It carries counts and slugs only: no task text, no memory content, no path, no account handle. The door's answer
may change the cadence and the desired state (how pause, read-only and delete reach the machine).
"""
from __future__ import annotations

import re

import datetime as _dt
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Optional

from .core import (CADENCE_DEFAULT, CADENCE_MAX, CADENCE_MIN, LAYER_VERSION, DeviceKey, LayerError, Paths,
                   find_secrets, iso, read_json, utcnow, write_json)
from .door import Door

STATES = ("provisioning", "active", "paused", "read_only", "moving")


SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")


def omarchy_version(paths: Paths) -> Optional[str]:
    """The installed Omarchy release as semver, or None. os-release's VERSION_ID (or BUILD_ID) comes first: on a 4.6.1
    install /usr/share/omarchy/version still reads `4.0.0.alpha` (seen on the Tart test VM, 17.12), which is neither
    the release nor semver, so a version file is used only when it is valid semver."""
    osr = paths.root / "etc/os-release"
    if osr.is_file():
        fields = {}
        for line in osr.read_text(encoding="utf-8", errors="replace").splitlines():
            k, _, v = line.partition("=")
            fields[k.strip()] = v.strip().strip('"')
        if fields.get("ID") == "omarchy":
            for k in ("VERSION_ID", "BUILD_ID"):
                if SEMVER.match(fields.get(k, "")):
                    return fields[k]
    for rel in ("usr/share/omarchy/version", "opt/omarchy/version"):
        p = paths.root / rel
        if p.is_file():
            v = p.read_text(encoding="utf-8").strip()[:40]
            if SEMVER.match(v):
                return v
    return None


def _running(name: str) -> bool:
    pgrep = shutil.which("pgrep")
    if not pgrep:
        return False
    return subprocess.run([pgrep, "-x", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def checks(paths: Paths, mounted: Callable[[str], bool] = os.path.ismount) -> dict:
    """Named local checks, each true or false; the beacon carries their counts and the failing names."""
    out = {}
    out["device-key-private"] = paths.device_key.is_file() and not (paths.device_key.stat().st_mode & 0o077)
    seed = read_json(paths.seed_copy) or {}
    out["provisioning-secret-gone"] = "provisioningSecret" not in (seed.get("pairing") or {})
    out["seed-source-gone"] = not paths.etc_seed.exists()
    dv = read_json(paths.state / "data-volume.json")
    if dv is not None:
        # the record says how first boot left it; after a reboot whose TPM2 unlock failed (`nofail` hides it) the state
        # folder is a plain folder on the shared root, so the volume must also be mounted now
        out["disk-encrypted"] = dv.get("state") == "encrypted" and mounted(str(paths.state / "data"))
    # the first beacon goes out from first boot's own beacon step, after pairing
    out["firstboot-done"] = (paths.steps / "pair").exists() or (paths.steps / "done").exists()
    agents = read_json(paths.state / "agents.json")
    if agents is not None:
        out["agents-installed"] = not agents.get("failed")
    return out


def build(paths: Paths, key: DeviceKey, *, running: Callable[[str], bool] = _running,
          now: Optional[_dt.datetime] = None, mounted: Callable[[str], bool] = os.path.ismount) -> dict:
    local = read_json(paths.instance)
    if not local:
        raise LayerError("not_paired", "no instance record yet")
    seed = read_json(paths.seed_copy) or {}
    agents = seed.get("agents", [])
    cad = int(local.get("cadenceSeconds") or CADENCE_DEFAULT)
    cad = min(max(cad, CADENCE_MIN), CADENCE_MAX)
    res = checks(paths, mounted)
    state = local.get("state") if local.get("state") in STATES else "provisioning"
    preset = local.get("factoryPreset")
    body = {"schema": "instance-beacon/1", "instanceId": local["instanceId"], "seq": int(local.get("seq", 0)) + 1,
            "at": iso(now or utcnow()), "cadenceSeconds": cad, "state": state,
            "mode": (local.get("instance") or {}).get("mode", seed.get("mode", "local")),
            "versions": {"app": None, "image": omarchy_version(paths), "harness": None,
                         "connector": LAYER_VERSION, "contract": "instance-beacon/1"},
            "checks": {"ok": sum(1 for v in res.values() if v), "warn": 0,
                       "fail": sum(1 for v in res.values() if not v),
                       "failing": sorted(k for k, v in res.items() if not v)[:16]},
            "agents": {"running": sum(1 for a in agents if running(a)), "expected": len(agents),
                       "names": list(agents)[:64]},
            "loops": {"running": 1 if res["firstboot-done"] else 0, "expected": 1},
            # MDM and mesh come from the grant's scope; the public layer enrols neither, so `not_required` until a
            # later step reads the grant's sealed enrolment items
            "mdm": "not_required", "mesh": "not_required",
            "factoryPreset": ({"id": preset.get("id"), "version": preset.get("version"), "state": "pending"}
                              if isinstance(preset, dict) else None),
            "memory": {"state": "none", "lastSyncAt": None},
            "deviceKeyId": key.key_id}
    if find_secrets(body):
        raise LayerError("beacon_secret", "a beacon field has a credential shape; nothing was sent")
    return key.sign(body)


CADENCE_DROPIN = "etc/systemd/system/fabric-instance-beacon.timer.d/10-cadence.conf"
BOOT_DELAY = "2min"  # the same as OnBootSec in system/fabric-instance-beacon.timer (a test ties the two)


def write_cadence(paths: Paths, seconds: int) -> bool:
    """The beacon timer's interval as a drop-in. OnUnitActiveSec is a list setting: the empty line clears the unit's
    own 5 minutes, else the timer would fire at the shorter of the two. An empty assignment resets every monotonic
    and calendar trigger of the timer (systemd.timer(5)), so the unit's OnBootSec is stated again after it.
    Returns True when the file changed."""
    dropin = paths.root / CADENCE_DROPIN
    text = f"[Timer]\nOnUnitActiveSec=\nOnBootSec={BOOT_DELAY}\nOnUnitActiveSec={int(seconds)}s\n"
    if dropin.is_file() and dropin.read_text(encoding="utf-8") == text:
        return False
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text(text, encoding="utf-8")
    os.chmod(dropin, 0o644)
    return True


def send(paths: Paths, key: DeviceKey, door: Optional[Door] = None, **kw) -> dict:
    local = read_json(paths.instance)
    if not local:
        raise LayerError("not_paired", "no instance record yet")
    msg = build(paths, key, **kw)
    # seq is persisted before sending: a crash after the send never reuses a number the door has seen
    local["seq"] = msg["seq"]
    write_json(paths.instance, local)
    door = door or Door(local["platformUrl"], key)
    ans = door.beacon(local["instanceId"], msg)
    local["lastBeaconAt"] = msg["at"]
    if ans.get("desiredState") in STATES:
        local["state"] = ans["desiredState"]
    elif msg["state"] == "provisioning" and ans.get("accepted"):
        local["state"] = "active"
    cad = ans.get("cadenceSeconds")
    if isinstance(cad, int) and CADENCE_MIN <= cad <= CADENCE_MAX:
        local["cadenceSeconds"] = cad
    write_json(paths.instance, local)  # the door's answer is kept before anything else can fail
    cadence_changed = False
    if isinstance(local.get("cadenceSeconds"), int) and (paths.root / CADENCE_DROPIN).exists():
        try:  # the timer is ours: follow the door's cadence
            cadence_changed = write_cadence(paths, local["cadenceSeconds"])
        except OSError:
            cadence_changed = False  # a read-only /etc keeps the old interval; the beacon itself went through
    return {"sent": msg["seq"], "accepted": bool(ans.get("accepted")), "state": local["state"],
            "cadenceSeconds": local.get("cadenceSeconds"), "cadenceChanged": cadence_changed}
