"""fabric-instance: make this Omarchy machine a Fabric instance and keep it reporting.

    fabric-instance seed-check <file>        validate a fabric-node-seed/2 of role instance (prints problems, never values)
    fabric-instance firstboot [--max-wait S] run or resume the first-boot steps (the systemd unit runs this)
    fabric-instance pair --seed <file>       pair this machine now, at its keyboard (local mode: asks consent)
    fabric-instance consent [--account ID]   accept the grant the machine names (local mode): asks on a terminal;
                                             without one, --account must equal the account it names
    fabric-instance beacon                   send one signed health beacon (the timer runs this)
    fabric-instance status [--json]          the steps, the pairing code if one is waiting, the instance id
    fabric-instance generalise               mark a build VM's disk as a generic image before it is captured
    fabric-instance reset                    forget an unfinished pairing and its seed on this machine (never once paired;
                                             machine-id, host keys and the data volume stay)

Exit codes: 0 done, 1 refused or failed (the code is printed), 2 usage, 65 a cloud claim refused for good,
75 waiting (for the person, the door or another run; retry later).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys

from . import beacon as beacon_mod
from .core import LAYER_VERSION, DeviceKey, LayerError, Paths, load_seed, read_json, validate_seed, write_json
from .firstboot import STEPS, Firstboot

EX_TEMPFAIL = 75
EX_FINAL = 65
WAITING = ("pairing_timeout", "door_unreachable", "consent_pending", "busy")  # exit 75: retry later


def pending_mode(paths: Paths) -> str:
    return str((read_json(paths.pending) or {}).get("mode") or "")


def _reset(paths: Paths) -> int:
    """Forget an unfinished pairing and its seed; `reset` runs it under the first-boot lock."""
    if read_json(paths.instance):
        print("reset: this machine is paired; nothing changed", file=sys.stderr)
        return 1
    if (read_json(paths.seed_copy) or {}).get("mode") == "cloud":
        # its key is pinned by the order: a new key would contest the order and fail it for good
        print("reset: this is a cloud VM waiting for its order; nothing changed", file=sys.stderr)
        return 1
    from .pairing import clear_code
    # only the layer's own pairing state and what the old seed brought (its SSH keys, its agent record): the
    # next `pair` or first boot reads a seed and applies it anew
    _remove_seed_ssh_keys(paths)
    if (paths.state / "agents.json").exists():
        (paths.state / "agents.json").unlink()
    for f in (paths.pending, paths.seed_copy, paths.state / "grant.json", paths.state / "consent",
              paths.state / "pairing-failed.json", paths.state / "sent-nonces.json", paths.device_key,
              paths.kem_key, paths.etc_seed, paths.pending.with_name(paths.pending.name + ".corrupt")):
        if f.exists():
            f.unlink()
    if paths.steps.exists():
        for f in paths.steps.iterdir():
            if f.name in ("seed", "hostname", "request", "pair", "ssh", "agents", "beacon", "done"):
                f.unlink()
    clear_code(paths)
    print("reset: the unfinished pairing and its seed are forgotten")
    return 0


def _remove_seed_ssh_keys(paths: Paths) -> None:
    """The SSH keys a seed added (and only those; the machine's own users' keys stay)."""
    added = read_json(paths.state / "ssh-keys-added.json") or {}
    if added.get("keys"):
        ak = paths.root / "home" / str(added.get("user")) / ".ssh/authorized_keys"
        if ak.is_file():
            keep = [ln for ln in ak.read_text(encoding="utf-8").splitlines(keepends=True)
                    if ln.strip() not in set(added["keys"])]
            ak.write_text("".join(keep), encoding="utf-8")
    f = paths.state / "ssh-keys-added.json"
    if f.exists():
        f.unlink()


def _status(paths: Paths) -> dict:
    local = read_json(paths.instance) or {}
    pending = read_json(paths.pending) or {}
    return {"schema": "fabric-instance-status/1", "layer": LAYER_VERSION,
            "steps": {s: (paths.steps / s).exists() for s in STEPS},
            "instanceId": local.get("instanceId"), "paired": bool(local), "state": local.get("state"),
            "pairing": ({"userCode": pending.get("userCode"), "fingerprint": pending.get("fingerprint"),
                         "sent": bool(pending.get("sent")),
                         "confirmAt": pending.get("confirmAt"), "expiresAt": pending.get("expiresAt"),
                         "offer": pending.get("offer")}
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
    sub.add_parser("reset")
    co = sub.add_parser("consent")
    co.add_argument("--account", help="the account id the machine names; required without a terminal")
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
            if out.get("code") == "cloud_claim_failed":
                return EX_FINAL  # the unit does not restart on this one (RestartPreventExitStatus)
            return EX_TEMPFAIL if out.get("code") in WAITING else 1
        if a.cmd == "consent":
            from .pairing import account_text
            offer = (read_json(paths.pending) or {}).get("offer")
            if not offer:
                print("consent: nothing to accept yet; once the code is entered on the website this machine names the "
                      "account, then run this again", file=sys.stderr)
                return 1
            ident = offer.get("owner") or offer.get("subject")
            print(f"The code was entered for {account_text(offer)}; this machine would run instance "
                  f"{offer.get('instance')} for it.")
            if a.account is not None:
                if a.account != ident:
                    print(f"consent: the machine names account {ident}, not {a.account}; nothing recorded",
                          file=sys.stderr)
                    return 1
            elif sys.stdin.isatty():
                try:
                    if input("Accept? [y/N] ").strip().lower() not in ("y", "yes"):
                        print("consent: not accepted; nothing recorded")
                        return 1
                except EOFError:
                    return 1
            else:
                print("consent: no terminal to ask on; pass --account with the account id named above", file=sys.stderr)
                return 1
            paths.state.mkdir(parents=True, exist_ok=True)
            write_json(paths.state / "consent", {"grantId": offer["grantId"], "account": ident,
                                                 "by": "the person at this machine"})
            print(f"consent recorded for this grant only (instance {offer.get('instance')}, account {ident})")
            return 0
        if a.cmd == "pair":
            doc = load_seed(a.seed)
            if doc.get("mode") != "local":
                # a cloud seed binds with no question to an order; on a person's keyboard only a local seed is taken
                print("pair: this is a cloud seed; `pair` takes a local seed only", file=sys.stderr)
                return 1
            if (paths.steps / "seed").exists():
                if read_json(paths.seed_copy) != doc and not read_json(paths.instance):
                    print("pair: this machine already read another seed; run `sudo fabric-instance reset` to start "
                          "over with this one", file=sys.stderr)
                    return 1
            else:
                write_json(paths.etc_seed, doc)
            # the person this runs for (who ran sudo, and a user this machine has): their SSH keys and agents, also
            # when the first-boot unit finishes it later; root without sudo records nobody
            import os as _os
            import pwd as _pwd
            user = _os.environ.get("SUDO_USER") or ""
            known = True
            if user and str(paths.root) == "/":
                try:
                    _pwd.getpwnam(user)
                except KeyError:
                    known = False
            if user and user != "root" and known:
                paths.state.mkdir(parents=True, exist_ok=True)
                write_json(paths.state / "instance-user.json", {"user": user})

            def ask(grant: dict) -> bool:
                from .pairing import account_text
                if fb._consent_file(grant):  # the person already accepted this grant with `fabric-instance consent`
                    return True
                acc = grant.get("account") or {}
                inst = grant.get("instance") or {}
                print(f"This machine will run instance {inst.get('name') or grant.get('instanceId')} for "
                      + account_text({"owner": acc.get("owner"), "subject": acc.get("subject"),
                                      "estate": acc.get("estate"), "role": acc.get("role")}) + ".")
                try:
                    return input("Accept? [y/N] ").strip().lower() in ("y", "yes")
                except EOFError:
                    # no answer at all (no terminal, closed input): wait, never refuse for the person
                    ident = acc.get("owner") or acc.get("subject")
                    print(f"\nNo answer read; nothing was refused. Accept with `sudo fabric-instance consent --account "
                          f"{ident}`, then run this `pair` again (or let the first-boot unit finish if it is enabled).")
                    return None

            fb = Firstboot(paths, max_wait_s=a.max_wait, consent=ask, announce=lambda t: print(t, flush=True))
            out = fb.run()
            p = read_json(paths.pending)  # only a live pairing: an expired one's code is never shown
            if out["state"] != "done" and p and p.get("sent") and p.get("userCode") and not p.get("offer") \
                    and not p.get("ack"):
                print(f"Enter code {p['userCode']} at {p['confirmAt']} (device {p['fingerprint']}), then run again.")
            elif out["state"] != "done" and p and (p.get("offer") or p.get("ack")):
                print("The code was entered; run this again to finish.")
            elif out["state"] != "done" and p:
                print("The door has not answered yet; run this again for the code.")
            print(json.dumps(out, sort_keys=True))
            return 0 if out["state"] == "done" else (EX_TEMPFAIL if out.get("code") in WAITING else 1)
        if a.cmd == "beacon":
            out = beacon_mod.send(paths, DeviceKey.load_or_create(paths.device_key, paths.kem_key))
            if out.get("cadenceChanged") and str(paths.root) == "/" and shutil.which("systemctl"):
                # the new interval applies from the next run of the timer
                subprocess.run(["systemctl", "daemon-reload"], check=False)
                subprocess.run(["systemctl", "restart", "fabric-instance-beacon.timer"], check=False)
            print(json.dumps(out, sort_keys=True))
            return 0
        if a.cmd == "status":
            s = _status(paths)
            if a.json:
                print(json.dumps(s, sort_keys=True, indent=2))
            else:
                from .pairing import account_text, printable
                done = [k for k, v in s["steps"].items() if v]
                print(f"fabric-instance {s['layer']}: steps done {len(done)}/{len(STEPS)}; "
                      f"instance {printable(s['instanceId']) if s['instanceId'] else 'not paired'}")
                pr = s["pairing"]
                if pr and pr.get("offer"):
                    o = pr["offer"]
                    print(f"pairing code {pr['userCode']} was entered for {account_text(o)}, instance "
                          f"{printable(o.get('instance'))}; accept it with: sudo fabric-instance consent --account "
                          f"{printable(o.get('owner') or o.get('subject'))}")
                elif pr and pr.get("userCode") and (pending_mode(paths) == "cloud"):
                    print(f"pairing code {pr['userCode']} (device {pr['fingerprint']}): confirm the machine on its "
                          f"order at {pr['confirmAt']}")
                elif pr and pr.get("userCode") and pr.get("sent"):
                    print(f"pairing code {pr['userCode']} (device {pr['fingerprint']}): enter it at {pr['confirmAt']}")
                elif pr:
                    print(f"pairing waits for the door (device {pr['fingerprint']})")
            return 0
        if a.cmd == "reset":
            import fcntl
            paths.state.mkdir(parents=True, exist_ok=True)
            lock = open(paths.state / "firstboot.lock", "a")  # the same lock as first boot and `pair`
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                lock.close()
                print("reset: a first boot or `pair` is running; stop it first, nothing changed", file=sys.stderr)
                return EX_TEMPFAIL
            try:
                return _reset(paths)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
                lock.close()
        if a.cmd == "generalise":
            paths.state.mkdir(parents=True, exist_ok=True)
            # The seed's SSH keys this build VM was given leave with it (only those; the image's own users stay).
            _remove_seed_ssh_keys(paths)
            for f in (paths.device_key, paths.kem_key, paths.instance, paths.pending, paths.seed_copy,
                      paths.state / "grant.json", paths.state / "consent", paths.state / "data-volume.json",
                      paths.state / "machine-salt", paths.state / "sent-nonces.json",
                      paths.state / "ssh-keys-added.json", paths.state / "pairing-failed.json", paths.etc_seed,
                      paths.state / "agents.json", paths.pending.with_name(paths.pending.name + ".corrupt"),
                      paths.state / "instance-user.json",
                      paths.journal, paths.issue,
                      paths.root / "var/lib/fabric-data.img"):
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
            # A clone must not keep the build VM's identity: an empty machine-id makes systemd generate one at the
            # clone's first boot, and sshd's key service makes host keys that are missing. The marker keeps only a
            # digest of the build's machine-id, so first boot can tell the two apart.
            mid = paths.root / "etc/machine-id"
            build = mid.read_text(encoding="utf-8").strip() if mid.is_file() else ""
            if mid.is_file():
                mid.write_text("", encoding="utf-8")
            for key in (paths.root / "etc/ssh").glob("ssh_host_*"):
                key.unlink()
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
            cadence = paths.root / beacon_mod.CADENCE_DROPIN
            if cadence.exists():
                cadence.unlink()
            digest = hashlib.sha256(build.encode()).hexdigest() if build else ""
            paths.generic_marker.write_text(f"generic {digest}".rstrip() + "\n", encoding="utf-8")
            print("generalised: the next boot makes a new identity and reads a new seed")
            return 0
    except LayerError as exc:
        # only the layer's own fixed texts are printed, never a value
        print(str(exc) if exc.code in ("no_access", "state_corrupt") else f"{exc.code}: refused", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
