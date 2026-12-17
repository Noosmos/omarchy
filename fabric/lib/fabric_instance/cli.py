"""fabric-instance: make this Omarchy machine a Fabric instance and keep it reporting.

    fabric-instance seed-check <file>        validate a fabric-node-seed/2 of role instance (prints problems, never values)
    fabric-instance firstboot [--max-wait S] run or resume the first-boot steps (the systemd unit runs this)
    fabric-instance pair --seed <file>       pair this machine now, at its keyboard (local mode: asks consent)
    fabric-instance beacon                   send one signed health beacon (the timer runs this)
    fabric-instance status [--json]          the steps, the pairing code if one is waiting, the instance id
    fabric-instance generalise               mark a build VM's disk as a generic image before it is captured

Exit codes: 0 done, 1 refused or failed (the code is printed), 2 usage, 75 waiting for the person (retry later).
"""
from __future__ import annotations

import argparse
import json
import sys

from . import beacon as beacon_mod
from .core import LAYER_VERSION, DeviceKey, LayerError, Paths, load_seed, read_json, validate_seed, write_json
from .firstboot import STEPS, Firstboot

EX_TEMPFAIL = 75


def _status(paths: Paths) -> dict:
    local = read_json(paths.instance) or {}
    pending = read_json(paths.pending) or {}
    return {"schema": "fabric-instance-status/1", "layer": LAYER_VERSION,
            "steps": {s: (paths.steps / s).exists() for s in STEPS},
            "instanceId": local.get("instanceId"), "paired": bool(local), "state": local.get("state"),
            "pairing": ({"userCode": pending.get("userCode"), "fingerprint": pending.get("fingerprint"),
                         "confirmAt": pending.get("confirmAt"), "expiresAt": pending.get("expiresAt")}
                        if pending else None),
            "lastBeaconAt": local.get("lastBeaconAt"), "seq": local.get("seq")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fabric-instance", description=__doc__.splitlines()[0])
    ap.add_argument("--root", help="operate under this root instead of / (tests and image builds)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("seed-check")
    sc.add_argument("file")
    pr = sub.add_parser("pair")
    pr.add_argument("--seed", required=True)
    pr.add_argument("--max-wait", type=float, default=900.0)
    fb = sub.add_parser("firstboot")
    fb.add_argument("--max-wait", type=float, default=600.0)
    sub.add_parser("beacon")
    st = sub.add_parser("status")
    st.add_argument("--json", action="store_true")
    sub.add_parser("generalise")
    a = ap.parse_args(argv)
    paths = Paths(a.root)
    try:
        if a.cmd == "seed-check":
            try:
                doc = json.loads(open(a.file, encoding="utf-8").read())
            except (OSError, ValueError):
                print("seed_unreadable: not readable JSON", file=sys.stderr)
                return 1
            problems = validate_seed(doc)
            for p in problems:
                print("problem: " + p)
            print("ok" if not problems else f"{len(problems)} problem(s)")
            return 0 if not problems else 1
        if a.cmd == "firstboot":
            out = Firstboot(paths, max_wait_s=a.max_wait).run()
            print(json.dumps(out, sort_keys=True))
            if out["state"] == "done":
                return 0
            return EX_TEMPFAIL if out.get("code") in ("pairing_timeout", "door_unreachable") else 1
        if a.cmd == "pair":
            doc = load_seed(a.seed)
            write_json(paths.etc_seed, doc)

            def ask(grant: dict) -> bool:
                acc = grant.get("account") or {}
                inst = grant.get("instance") or {}
                print(f"This machine will run instance {inst.get('name') or grant.get('instanceId')} "
                      f"for {acc.get('subject')} (role {acc.get('role')}).")
                try:
                    return input("Accept? [y/N] ").strip().lower() in ("y", "yes")
                except EOFError:
                    return False

            fb = Firstboot(paths, max_wait_s=a.max_wait, consent=ask)
            p = read_json(paths.pending)
            out = fb.run()
            p = read_json(paths.pending) or p
            if out["state"] != "done" and p:
                print(f"Enter code {p['userCode']} at {p['confirmAt']} (device {p['fingerprint']}), then run again.")
            print(json.dumps(out, sort_keys=True))
            return 0 if out["state"] == "done" else (EX_TEMPFAIL if out.get("code") == "pairing_timeout" else 1)
        if a.cmd == "beacon":
            out = beacon_mod.send(paths, DeviceKey.load_or_create(paths.device_key, paths.kem_key))
            print(json.dumps(out, sort_keys=True))
            return 0
        if a.cmd == "status":
            s = _status(paths)
            if a.json:
                print(json.dumps(s, sort_keys=True, indent=2))
            else:
                done = [k for k, v in s["steps"].items() if v]
                print(f"fabric-instance {s['layer']}: steps done {len(done)}/{len(STEPS)}; "
                      f"instance {s['instanceId'] or 'not paired'}")
                if s["pairing"]:
                    print(f"pairing code {s['pairing']['userCode']} (device {s['pairing']['fingerprint']})")
            return 0
        if a.cmd == "generalise":
            paths.state.mkdir(parents=True, exist_ok=True)
            for f in (paths.device_key, paths.kem_key, paths.instance, paths.pending, paths.seed_copy,
                      paths.state / "grant.json", paths.state / "consent", paths.state / "data-volume.json",
                      paths.journal):
                if f.exists():
                    f.unlink()
            if paths.steps.exists():
                for f in paths.steps.iterdir():
                    f.unlink()
            # A clone must make its own data volume: drop the build VM's crypttab and fstab lines for it.
            for name in ("etc/crypttab", "etc/fstab"):
                tab = paths.root / name
                if tab.is_file():
                    lines = tab.read_text(encoding="utf-8").splitlines(keepends=True)
                    keep = [ln for ln in lines if "fabric-data" not in ln]
                    if keep != lines:
                        tab.write_text("".join(keep), encoding="utf-8")
            # First boot runs again on the clone (its last step disabled it on the build VM); the beacon waits for
            # the clone's own pairing, which re-enables it with the clone's cadence.
            wants = paths.root / "etc/systemd/system/multi-user.target.wants"
            wants.mkdir(parents=True, exist_ok=True)
            fb_link = wants / "fabric-instance-firstboot.service"
            if not fb_link.is_symlink():
                fb_link.symlink_to("/usr/lib/systemd/system/fabric-instance-firstboot.service")
            timers = paths.root / "etc/systemd/system/timers.target.wants/fabric-instance-beacon.timer"
            if timers.is_symlink() or timers.exists():
                timers.unlink()
            cadence = paths.root / "etc/systemd/system/fabric-instance-beacon.timer.d/10-cadence.conf"
            if cadence.exists():
                cadence.unlink()
            paths.generic_marker.write_text("generic\n", encoding="utf-8")
            print("generalised: the next boot makes a new identity and reads a new seed")
            return 0
    except LayerError as exc:
        print(f"{exc.code}: refused", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
