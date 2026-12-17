"""Tests of the Fabric instance layer: python3 -m unittest discover -s fabric/tests -p 'test_*.py'

Standard library only; every test runs under a temporary root with a loopback door, no network, no root.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAYER = HERE.parent
sys.path.insert(0, str(LAYER / "lib"))
sys.path.insert(0, str(HERE))

from fabric_instance import beacon as beacon_mod  # noqa: E402
from fabric_instance import ed25519  # noqa: E402
from fabric_instance.core import (DeviceKey, LayerError, Paths, b64url, iso, read_json, utcnow,  # noqa: E402
                                  validate_seed)
from fabric_instance.firstboot import Firstboot, Runner  # noqa: E402
from fake_door import FakeDoor  # noqa: E402



class DryRunner(Runner):
    def __init__(self, present=()):
        super().__init__(dry=True)
        self.present = set(present)

    def output(self, argv):
        self.calls.append(list(argv))
        if argv[-2:-1] == ["--package"]:  # what omarchy-install-ai-cli --package answers
            return {"claude": "claude-code", "codex": "openai-codex"}.get(argv[-1], "") + "\n"
        return ""

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.present else None


def seed_for(door: FakeDoor, mode="local", secret=None, cloud_id=None, **extra) -> dict:
    s = {"schema": "fabric-node-seed/2", "role": "instance", "mode": mode,
         "pairing": {"platformUrl": door.url, "doorPublicKey": door.public_key_b64},
         "hostname": "studio-vm-1", "agents": ["claude", "codex"], "defaultAgent": "claude",
         "ssh": {"authorizedKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample test"]}}
    if mode == "cloud":
        s["pairing"].update({"cloudId": cloud_id or door.order_cloud(secret or "x" * 30),
                             "provisioningSecret": secret or "x" * 30,
                             "claimDeadline": iso(utcnow() + _dt.timedelta(hours=1))})
    s.update(extra)
    return s


def new_secret() -> str:
    return b64url(secrets.token_bytes(24))


class Root:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.paths = Paths(str(self.root))
        self.media = self.root / "media-cidata"
        self.media.mkdir()
        os.environ["FABRIC_INSTANCE_SEED_DIRS"] = str(self.media)

    def put_seed(self, seed: dict, where="media") -> Path:
        if seed.get("mode") == "cloud":
            self.as_image()
        target = self.paths.etc_seed if where == "etc" else self.media / "fabric-node-seed.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(seed), encoding="utf-8")
        return target

    def as_image(self) -> None:
        """This disk was one of our generalised images (first boot's identity step records it): a cloud seed is taken."""
        self.paths.state.mkdir(parents=True, exist_ok=True)
        (self.paths.state / "origin.json").write_text('{"image": true}')

    def close(self):
        os.environ.pop("FABRIC_INSTANCE_SEED_DIRS", None)
        self.tmp.cleanup()


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(ed25519.public_key(sk).hex(),
                         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = ed25519.sign(sk, b"")
        self.assertEqual(sig.hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc"
                                    "61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519.verify(ed25519.public_key(sk), b"", sig))
        self.assertFalse(ed25519.verify(ed25519.public_key(sk), b"x", sig))

    def test_small_order_key_refused(self):
        identity = (1).to_bytes(32, "little")
        self.assertTrue(ed25519.is_small_order(identity))
        self.assertFalse(ed25519.verify(identity, b"", bytes(64)))


class SeedTest(unittest.TestCase):
    def setUp(self):
        self.door = FakeDoor()

    def tearDown(self):
        self.door.close()

    def test_valid_local_and_cloud(self):
        self.assertEqual(validate_seed(seed_for(self.door)), [])
        self.assertEqual(validate_seed(seed_for(self.door, "cloud", secret=new_secret())), [])

    def test_refusals(self):
        def with_pairing(**kw):
            s = seed_for(self.door)
            s["pairing"] = dict(s["pairing"], **kw)
            return s
        cloud = seed_for(self.door, "cloud", secret=new_secret())
        no_secret = json.loads(json.dumps(cloud))
        no_secret["pairing"].pop("provisioningSecret")
        late = json.loads(json.dumps(cloud))
        late["pairing"]["claimDeadline"] = iso(utcnow() - _dt.timedelta(seconds=1))
        cases = {
            "plain http door": with_pairing(platformUrl="http://door.example"),
            "bad door key": with_pairing(doorPublicKey="AAAA"),
            "role node": seed_for(self.door, role="node"),
            "old schema": seed_for(self.door, schema="fabric-instance-seed/1"),
            "cloud without secret": no_secret,
            "claim deadline passed": late,
            "secret on a local seed": with_pairing(provisioningSecret=new_secret()),
            "credential elsewhere": seed_for(self.door, notes="sk-" + "a" * 30),
            "unknown field": seed_for(self.door, password="x"),
            "default agent not installed": seed_for(self.door, defaultAgent="opencode"),
        }
        for name, seed in cases.items():
            with self.subTest(name):
                self.assertNotEqual(validate_seed(seed), [], name)

    def test_problems_never_echo_the_secret(self):
        secret = new_secret()
        seed = seed_for(self.door, "cloud", secret=secret)
        seed["pairing"]["claimDeadline"] = "soon"
        self.assertNotIn(secret, " ".join(validate_seed(seed)))

    def test_code_is_derived_from_key_and_nonce(self):
        from fabric_instance.core import user_code
        pub, nonce = ed25519.public_key(bytes(32)), b64url(bytes(32))
        code = user_code(pub, nonce)
        self.assertRegex(code, r"^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$")
        self.assertEqual(code, user_code(pub, nonce))
        self.assertNotEqual(code, user_code(ed25519.public_key(bytes([1] * 32)), nonce))


def fb(r, runner=None, **kw):
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("max_wait_s", 0)
    return Firstboot(r.paths, runner=runner or DryRunner(), **kw)


def consent_cli(r, account="psp_fixture0001") -> int:
    """What the person runs at the machine once it names the account: `fabric-instance consent`."""
    from fabric_instance import cli
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return cli.main(["--root", str(r.root), "consent", "--account", account])


class PairingFlowTest(unittest.TestCase):
    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_local_code_flow_with_consent_resumes_and_beats(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            out = fb(self.r).run()
            self.assertEqual((out["state"], out["code"]), ("failed", "pairing_timeout"))
            pending = read_json(self.r.paths.pending)
            issue = self.r.paths.issue.read_text()
            self.assertIn(pending["userCode"], issue)
            self.assertIn(pending["fingerprint"], issue)
            door.confirm(pending["userCode"])  # the person types the code the machine derived
            out = fb(self.r, consent=lambda g: g["account"]["role"] == "owner").run()
            self.assertEqual(out["state"], "done", out)
            local = read_json(self.r.paths.instance)
            self.assertEqual(local["seq"], 1)
            self.assertEqual(local["state"], "active")
            self.assertEqual(local["cadenceSeconds"], 120)
            self.assertFalse(self.r.paths.issue.exists())
            self.assertTrue(all(ok for _, _, ok in door.calls), door.calls)
            b = door.beacons[0]
            self.assertEqual((b["schema"], b["mode"], b["agents"]["expected"]), ("instance-beacon/1", "local", 2))
            self.assertTrue(b["signature"].startswith("ed25519:"))
            for f in (self.r.paths.device_key, self.r.paths.kem_key, self.r.paths.instance, self.r.paths.seed_copy):
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, f)
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            door.desired = "paused"
            out = beacon_mod.send(self.r.paths, key, running=lambda n: n == "claude")
            self.assertEqual((out["sent"], out["state"]), (2, "paused"))
            self.assertEqual(door.beacons[-1]["agents"]["running"], 1)
            from fabric_instance.door import Door
            with self.assertRaises(LayerError) as cm:
                Door(door.url, key).beacon(local["instanceId"], door.beacons[-1])
            self.assertEqual(cm.exception.code, "replay")
            self.assertEqual(fb(self.r).run()["state"], "done")
            cad = (self.r.root / "etc/systemd/system/fabric-instance-beacon.timer.d/10-cadence.conf").read_text()
            self.assertIn("OnUnitActiveSec=120s", cad)

    def test_local_without_consent_waits_and_a_refusal_asks_again(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            out = fb(self.r).run()  # no consent yet: the unit waits, it never refuses for the person
            self.assertEqual(out["code"], "consent_pending")
            self.assertIsNotNone(read_json(self.r.paths.pending))
            self.assertEqual([r.get("acks", 0) for r in door.requests.values()], [0])
            out = fb(self.r, consent=lambda g: False).run()  # the person said no at the prompt
            self.assertEqual(out["code"], "consent_refused")
            self.assertIsNone(read_json(self.r.paths.instance))
            self.assertIsNone(read_json(self.r.paths.pending))
            self.assertEqual(door.instances, {})

    def test_cloud_pairs_after_the_order_owner_confirms_and_forgets_the_secret(self):
        with FakeDoor() as door:
            secret = new_secret()
            seed = seed_for(door, "cloud", secret=secret)
            src = self.r.put_seed(seed, where="etc")
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")
            door.confirm_cloud(seed["pairing"]["cloudId"])  # no typing: the cabinet finds it by the cloud row
            out = fb(self.r).run()
            self.assertEqual(out["state"], "done", out)
            self.assertFalse(src.exists(), "cloud-init's seed copy must be gone")
            self.assertNotIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            local = read_json(self.r.paths.instance)
            self.assertEqual(local["instanceId"], door.clouds[seed["pairing"]["cloudId"]]["instanceId"])
            for f in self.r.root.rglob("*"):
                if f.is_file():
                    self.assertNotIn(secret.encode(), f.read_bytes(), f"secret left in {f}")

    def test_cloud_with_a_wrong_secret_is_refused(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            seed["pairing"]["provisioningSecret"] = new_secret()
            self.r.put_seed(seed)
            out = fb(self.r).run()  # refused at the early request; the pair step then reads the recorded refusal
            self.assertEqual((out["at_step"], out["code"]), ("pair", "cloud_claim_failed"))
            self.assertEqual(read_json(self.r.paths.state / "pairing-failed.json")["code"], "unauthorised")

    def test_grant_signed_by_another_key_is_refused(self):
        with FakeDoor() as door:
            other = FakeDoor()
            door.grant_hook = lambda g: other.sign(g)
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            out = fb(self.r, consent=lambda g: True).run()
            self.assertEqual(out["code"], "bad_door_signature")
            self.assertIsNone(read_json(self.r.paths.instance))
            other.close()

    def test_grant_echo_checks(self):
        tamper = {
            "another device": lambda g: dict(g, devicePublicKey=b64url(ed25519.public_key(bytes(32)))),
            "another nonce": lambda g: dict(g, nonce=b64url(bytes(32))),
            "not one-time": lambda g: dict(g, oneTime=False),
            "lives too long": lambda g: dict(g, expiresAt=iso(utcnow() + _dt.timedelta(hours=1))),
            "another mode": lambda g: dict(g, instance=dict(g["instance"], mode="cloud")),
        }
        for name, hook in tamper.items():
            with self.subTest(name):
                r = Root()
                try:
                    with FakeDoor() as door:
                        door.grant_hook = hook
                        r.put_seed(seed_for(door))
                        fb(r).run()
                        door.confirm(read_json(r.paths.pending)["userCode"])
                        out = fb(r, consent=lambda g: True).run()
                        self.assertIn(out.get("code"), ("grant_mismatch", "grant_invalid"), name)
                        self.assertIsNone(read_json(r.paths.instance))
                finally:
                    r.close()

    def test_denied_request_starts_over_with_a_new_code(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            first = read_json(self.r.paths.pending)["userCode"]
            door.confirm(first, approve=False)
            self.assertEqual(fb(self.r).run()["code"], "pairing_denied")
            fb(self.r).run()
            self.assertNotEqual(read_json(self.r.paths.pending)["userCode"], first)

    def test_no_seed_fails_at_the_seed_step(self):
        out = Firstboot(self.r.paths, runner=DryRunner()).run()
        self.assertEqual((out["state"], out["at_step"], out["code"]), ("failed", "seed", "no_seed"))

    def test_agents_use_omarchy_installer_when_present(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            runner = DryRunner(present={"omarchy-install-ai-cli"})
            fb(self.r, runner=runner).run()
            # the package as root, named by Omarchy's own installer; never Omarchy's per-user scripts as root
            self.assertIn(["/usr/bin/omarchy-install-ai-cli", "--package", "claude"], runner.calls)
            # one transaction as Omarchy's omarchy-pkg-add does it; no system upgrade outside `omarchy update`
            self.assertIn(["pacman", "-S", "--noconfirm", "--needed", "--", "claude-code", "openai-codex"],
                          runner.calls)
            self.assertEqual(read_json(self.r.paths.state / "agents.json")["installed"], ["claude", "codex"])
            self.assertFalse([c for c in runner.calls if c[0] == "/usr/bin/omarchy-install-ai-cli" and len(c) == 2])
            ak = self.r.root / "home/fabric/.ssh/authorized_keys"
            self.assertEqual(stat.S_IMODE(ak.stat().st_mode), 0o600)

    def test_generic_image_gets_a_new_identity(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            (self.r.root / "etc/ssh").mkdir(parents=True)
            (self.r.root / "etc/ssh/ssh_host_ed25519_key").write_text("build-vm-key")
            (self.r.root / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")
            rc = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "generalise"],
                                capture_output=True, text=True).returncode
            self.assertEqual(rc, 0)
            fb(self.r, runner=DryRunner(present={"ssh-keygen"})).run()
            self.assertFalse((self.r.root / "etc/ssh/ssh_host_ed25519_key").exists())
            self.assertEqual((self.r.root / "etc/machine-id").read_text(), "")
            self.assertFalse(self.r.paths.generic_marker.exists())


class CliTest(unittest.TestCase):
    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None):
        env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media))
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=env, timeout=120, input=stdin)

    def test_firstboot_cli_never_prints_the_secret(self):
        with FakeDoor() as door:
            secret = new_secret()
            seed = seed_for(door, "cloud", secret=secret)
            self.r.put_seed(seed)
            p = self.cli("firstboot", "--max-wait", "0")
            self.assertEqual(p.returncode, 75, p.stdout + p.stderr)
            door.confirm_cloud(seed["pairing"]["cloudId"])
            p2 = self.cli("firstboot", "--max-wait", "0")
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
            for text in (p.stdout, p.stderr, p2.stdout, p2.stderr, self.r.paths.journal.read_text()):
                self.assertNotIn(secret, text)
            st = json.loads(self.cli("status", "--json").stdout)
            self.assertTrue(st["paired"])
            self.assertEqual(st["state"], "active")

    def test_interactive_pair_asks_consent(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            self.assertEqual(p.returncode, 75, p.stdout + p.stderr)
            self.assertIn("Enter code", p.stdout)
            door.confirm(json.loads(self.cli("status", "--json").stdout)["pairing"]["userCode"])
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0", stdin="y\n")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("Accept?", p.stdout)

    def test_seed_check(self):
        door = FakeDoor()
        good = self.r.root / "good.json"
        good.write_text(json.dumps(seed_for(door)))
        bad = self.r.root / "bad.json"
        bad.write_text(json.dumps(seed_for(door, mode="desk")))
        self.assertEqual(self.cli("seed-check", str(good)).returncode, 0)
        self.assertEqual(self.cli("seed-check", str(bad)).returncode, 1)
        door.close()


class LayerInstallTest(unittest.TestCase):
    def test_install_is_complete_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = lambda: subprocess.run(["bash", str(LAYER / "install/fabric-layer.sh"), "--root", tmp, "--enable"],
                                         capture_output=True, text=True)
            p = run()
            self.assertEqual(p.returncode, 0, p.stderr)
            root = Path(tmp)
            for rel in ("usr/bin/fabric-instance", "usr/lib/fabric-instance/fabric_instance/cli.py",
                        "usr/lib/systemd/system/fabric-instance-firstboot.service",
                        "usr/lib/systemd/system/fabric-instance-beacon.timer",
                        "usr/share/fabric-instance/fabric-node-seed-instance.schema.json",
                        "usr/share/fabric-instance/metadata-urls"):
                self.assertTrue((root / rel).is_file(), rel)
            self.assertEqual(stat.S_IMODE((root / "var/lib/fabric-instance").stat().st_mode), 0o700)
            link = root / "etc/systemd/system/multi-user.target.wants/fabric-instance-firstboot.service"
            self.assertEqual(os.readlink(link), "/usr/lib/systemd/system/fabric-instance-firstboot.service")
            before = {p: p.stat().st_mtime_ns for p in root.rglob("*") if p.is_file()}
            self.assertEqual(run().returncode, 0)
            after = {p: p.stat().st_mtime_ns for p in root.rglob("*") if p.is_file()}
            self.assertEqual(before, after, "a second install must change nothing")

    def test_units_run_only_installed_commands(self):
        for unit in (LAYER / "system").iterdir():
            for line in unit.read_text().splitlines():
                if line.startswith("ExecStart="):
                    cmd = line.split("=", 1)[1].split()[0]
                    self.assertIn(cmd, ("/usr/bin/fabric-instance", "/usr/bin/mkdir", "/usr/bin/mount"), unit.name)


class BuildScriptsTest(unittest.TestCase):
    def test_cloud_image_plan_and_host_refusal(self):
        script = str(LAYER / "build/build-cloud-image.sh")
        p = subprocess.run(["bash", script, "--plan", "--arch", "x86_64"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn("omarchy-iso-test", p.stdout)
        self.assertIn("host check", p.stdout)
        can_build = sys.platform.startswith("linux") and os.path.exists("/dev/kvm")
        if not can_build:
            p = subprocess.run(["bash", script, "--iso", "x.iso", "--iso-repo", "x", "--out", "x"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 3, p.stderr)
            self.assertIn("cannot build", p.stderr)
        self.assertEqual(subprocess.run(["bash", script, "--arch", "sparc"], capture_output=True).returncode, 2)
        p = subprocess.run(["bash", script, "--plan", "--arch", "aarch64"], capture_output=True, text=True)
        self.assertIn("boots x86_64 only", p.stdout)  # the harness's limit is named, never a late failure inside it

    def test_seed_drive(self):
        import shutil
        script = str(LAYER / "build/make-seed-drive.sh")
        door = FakeDoor()
        with tempfile.TemporaryDirectory() as tmp:
            seed = Path(tmp) / "seed.json"
            seed.write_text(json.dumps(seed_for(door)))
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps(seed_for(door, mode="desk")))
            out = Path(tmp) / "cidata.iso"
            p = subprocess.run(["bash", script, "--seed", str(bad), "--out", str(out)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertFalse(out.exists())
            if not any(shutil.which(t) for t in ("xorriso", "genisoimage", "hdiutil")):
                self.skipTest("no ISO writer on this host")
            p = subprocess.run(["bash", script, "--seed", str(seed), "--out", str(out)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            data = out.read_bytes()
            self.assertIn(b"CIDATA", data.upper()[:65536 * 4])
            self.assertIn(b"fabric-node-seed/2", data)
            p = subprocess.run(["bash", script, "--seed", str(seed), "--out", str(out)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, "an existing drive is never overwritten")
        door.close()


class DataVolumeTest(unittest.TestCase):
    """The per-VM encrypted data volume: made with a TPM2-held key, deferred and reported without one."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_cloud_vm_with_tpm2_gets_an_encrypted_volume_and_no_key_stays(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            (self.r.root / "dev").mkdir(parents=True, exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            runner = DryRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"})
            self.assertEqual(fb(self.r, runner=runner).run()["code"], "pairing_timeout")
            door.confirm_cloud(seed["pairing"]["cloudId"])
            res = fb(self.r, runner=DryRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"})).run()
            self.assertEqual(res["state"], "done", res)
            heads = [c[0] for c in runner.calls]
            order = ["fallocate", "cryptsetup", "systemd-cryptenroll", "cryptsetup", "mkfs.btrfs", "mount"]
            pos = [heads.index(order[0])]
            for name in order[1:]:
                pos.append(heads.index(name, pos[-1] + 1))
            self.assertEqual(pos, sorted(pos))
            enroll = runner.calls[heads.index("systemd-cryptenroll")]
            self.assertIn("--tpm2-device", enroll)
            self.assertFalse((self.r.root / "run/fabric-instance/data-volume.key").exists())
            self.assertFalse((self.r.root / "run/fabric-instance/private/data-volume.key").exists())
            self.assertEqual(read_json(self.r.paths.state / "data-volume.json")["state"], "encrypted")
            self.assertIn("tpm2-device=auto", (self.r.root / "etc/crypttab").read_text())
            self.assertIn("/var/lib/fabric-instance/data", (self.r.root / "etc/fstab").read_text())
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            body = beacon_mod.build(self.r.paths, key, mounted=lambda p: True)
            self.assertNotIn("disk-encrypted", body["checks"]["failing"])
            # after a reboot whose TPM2 unlock failed the state folder is a plain folder: no longer "encrypted"
            body = beacon_mod.build(self.r.paths, key, mounted=lambda p: False)
            self.assertIn("disk-encrypted", body["checks"]["failing"])
            # A second run changes nothing (resumable and idempotent).
            again = DryRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"})
            fb(self.r, runner=again).run()
            self.assertEqual(again.calls, [])
            self.assertEqual(len((self.r.root / "etc/crypttab").read_text().splitlines()), 1)

    def test_cloud_vm_without_tpm2_defers_and_the_beacon_says_so(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            runner = DryRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"})
            self.assertEqual(fb(self.r, runner=runner).run()["code"], "pairing_timeout")
            door.confirm_cloud(seed["pairing"]["cloudId"])
            res = fb(self.r, runner=DryRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"})).run()
            self.assertEqual(res["state"], "done", res)
            self.assertNotIn("cryptsetup", [c[0] for c in runner.calls])
            rec = read_json(self.r.paths.state / "data-volume.json")
            self.assertEqual((rec["state"], rec["reason"]), ("deferred", "no-tpm2"))
            body = beacon_mod.build(self.r.paths, DeviceKey.load_or_create(self.r.paths.device_key,
                                                                           self.r.paths.kem_key))
            self.assertIn("disk-encrypted", body["checks"]["failing"])

    def test_local_machine_gets_no_volume_unless_asked(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r, runner=DryRunner()).run()
            self.assertIsNone(read_json(self.r.paths.state / "data-volume.json"))

    def test_seed_data_volume_checks(self):
        with FakeDoor() as door:
            good = seed_for(door, "cloud", secret=new_secret(), dataVolume={"device": "/dev/vdb"})
            self.assertEqual(validate_seed(good), [])
            for bad in ({"device": "vdb"}, {"sizeGb": 0}, {"sizeGb": True}, {"size": 8}, "big"):
                seed = seed_for(door, "cloud", secret=new_secret(), dataVolume=bad)
                self.assertTrue(any("dataVolume" in x for x in validate_seed(seed)), bad)


class ImageVersionTest(unittest.TestCase):
    def test_os_release_wins_and_only_semver_is_reported(self):
        r = Root()
        try:
            (r.root / "etc").mkdir(parents=True, exist_ok=True)
            (r.root / "usr/share/omarchy").mkdir(parents=True)
            (r.root / "usr/share/omarchy/version").write_text("4.0.0.alpha\n")
            self.assertIsNone(beacon_mod.omarchy_version(r.paths))
            (r.root / "etc/os-release").write_text('NAME="Omarchy"\nID=omarchy\nBUILD_ID="4.6.1"\nVERSION_ID="4.6.1"\n')
            self.assertEqual(beacon_mod.omarchy_version(r.paths), "4.6.1")
            (r.root / "etc/os-release").write_text('ID=arch\nVERSION_ID="9.9.9"\n')
            (r.root / "usr/share/omarchy/version").write_text("4.7.0\n")
            self.assertEqual(beacon_mod.omarchy_version(r.paths), "4.7.0")
        finally:
            r.close()


class GeneraliseTest(unittest.TestCase):
    def test_a_paired_build_vm_generalises_into_a_clean_image(self):
        r = Root()
        try:
            with FakeDoor() as door:
                seed = seed_for(door, "cloud", secret=new_secret())
                r.put_seed(seed)
                (r.root / "dev").mkdir(parents=True, exist_ok=True)
                (r.root / "dev/tpmrm0").write_text("")
                tools = {"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}
                fb(r, runner=DryRunner(present=tools)).run()
                door.confirm_cloud(seed["pairing"]["cloudId"])
                self.assertEqual(fb(r, runner=DryRunner(present=tools)).run()["state"], "done")
            (r.root / "etc/fstab").write_text("UUID=1 / btrfs defaults 0 0\n" + (r.root / "etc/fstab").read_text())
            timer = r.root / "etc/systemd/system/timers.target.wants/fabric-instance-beacon.timer"
            timer.parent.mkdir(parents=True, exist_ok=True)
            timer.symlink_to("/usr/lib/systemd/system/fabric-instance-beacon.timer")
            rc = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(r.root), "generalise"],
                                capture_output=True, text=True).returncode
            self.assertEqual(rc, 0)
            for name in ("device-key.seed", "kem-key.private", "instance.json", "grant.json", "seed.json",
                         "data-volume.json"):
                self.assertFalse((r.paths.state / name).exists(), name)
            self.assertEqual(list(r.paths.steps.iterdir()), [])
            self.assertNotIn("fabric-data", (r.root / "etc/crypttab").read_text())
            self.assertEqual((r.root / "etc/fstab").read_text(), "UUID=1 / btrfs defaults 0 0\n")
            self.assertTrue((r.root / "etc/systemd/system/multi-user.target.wants/"
                                      "fabric-instance-firstboot.service").is_symlink())
            self.assertFalse(timer.is_symlink())
            self.assertFalse((r.root / "etc/systemd/system/fabric-instance-beacon.timer.d/10-cadence.conf").exists())
            self.assertTrue(r.paths.generic_marker.exists())
        finally:
            r.close()


class MetadataSeedTest(unittest.TestCase):
    def test_seed_from_link_local_user_data_only(self):
        import http.server
        import threading
        r = Root()
        r.as_image()  # a VM made from the image: the metadata route serves cloud VMs
        try:
            with FakeDoor() as door:
                seed = seed_for(door, "cloud", secret=new_secret())
                body = json.dumps(seed).encode()

                class H(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *a):
                        pass

                    def do_GET(self):
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    listing = r.root / "usr/share/fabric-instance/metadata-urls"
                    listing.parent.mkdir(parents=True)
                    listing.write_text("http://example.com/user-data\n"
                                       f"http://127.0.0.1:{srv.server_address[1]}/metadata/v1/user-data\n")
                    out = fb(r).run()  # loopback metadata is a test-only address: refused without the switch
                    self.assertEqual((out["at_step"], out["code"]), ("seed", "no_seed"), out)
                    os.environ["FABRIC_INSTANCE_TEST_METADATA"] = "1"
                    try:
                        out = fb(r).run()
                    finally:
                        os.environ.pop("FABRIC_INSTANCE_TEST_METADATA", None)
                    self.assertEqual((out["at_step"], out["code"]), ("pair", "pairing_timeout"), out)
                    self.assertEqual(read_json(r.paths.seed_copy)["pairing"]["cloudId"], seed["pairing"]["cloudId"])
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            r.close()


class ContractShapeTest(unittest.TestCase):
    """The bodies the machine sends match the instance contract's closed shapes (pairing-request/1 machine block,
    signed pairing-ack/1, cloudId as the platform writes it)."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def _facts(self, machine_id: str):
        from fabric_instance import pairing
        (self.r.root / "etc").mkdir(exist_ok=True)
        (self.r.root / "etc/machine-id").write_text(machine_id + "\n")
        (self.r.root / "etc/os-release").write_text('NAME="Omarchy"\nID=omarchy\nVERSION_ID="4.6.1"\n')
        dmi = self.r.root / "sys/class/dmi/id/product_name"
        dmi.parent.mkdir(parents=True, exist_ok=True)
        dmi.write_text("Apple Virtualization  Generic Platform\n")
        return pairing.machine_facts(self.r.paths)

    def test_machine_block_is_closed_and_never_the_raw_machine_id(self):
        raw = secrets.token_hex(16)
        m = self._facts(raw)
        self.assertEqual(set(m), {"machineId", "platform", "arch", "model", "hostname", "osVersion"})
        self.assertRegex(m["machineId"], r"^sha256:[0-9a-f]{64}$")
        self.assertNotIn(raw, json.dumps(m))
        self.assertEqual((m["platform"], m["osVersion"], m["model"]),
                         ("linux", "omarchy-4.6.1", "Apple Virtualization Generic Platform"))
        self.assertIn(m["arch"], ("arm64", "x86_64"))
        self.assertEqual(self._facts(raw)["machineId"], m["machineId"], "stable on one machine")
        self.assertNotEqual(self._facts(secrets.token_hex(16))["machineId"], m["machineId"], "new on a clone")

    def test_ack_is_a_signed_pairing_ack_and_an_unsigned_one_is_refused(self):
        from fabric_instance.door import Door
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            pending = read_json(self.r.paths.pending)
            door.confirm(pending["userCode"])
            out = fb(self.r, consent=lambda g: True).run()
            self.assertEqual(out["state"], "done", out)
            r = door.requests[pending["requestId"]]
            self.assertEqual(r["state"], "acked")
            # a bare {grantId, accepted} ack (the shape before the contract closed) is refused even when call-signed
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            r["state"] = "granted"
            with self.assertRaises(LayerError) as cm:
                Door(door.url, key).ack(pending["requestId"], {"grantId": r["grant"]["grantId"], "accepted": True})
            self.assertEqual(cm.exception.code, "bad_signature")

    def test_cloud_seed_takes_a_uuid_or_a_ulid_cloud_id(self):
        with FakeDoor() as door:
            for cid in ("0f8fad5b-d9cb-469f-a165-70867728950e", "01KCN4ZJ3Q8W7V2M5X9T6R1B0D"):
                s = seed_for(door, "cloud", secret=new_secret(), cloud_id=cid)
                self.assertEqual(validate_seed(s), [], cid)
            s = seed_for(door, "cloud", secret=new_secret(), cloud_id="cloud-1")
            self.assertTrue(any("cloudId" in p for p in validate_seed(s)))


class FailRunner(DryRunner):
    """A dry runner where named commands fail (exit 1, which `check=True` turns into a refusal)."""

    def __init__(self, present=(), fail=(), rc=None):
        super().__init__(present)
        self.fail = set(fail)
        self.rc = rc or {}

    def run(self, argv, check=True):
        self.calls.append(list(argv))
        rc = self.rc.get(argv[0], 1 if argv[0] in self.fail else 0)
        if check and rc:
            raise LayerError("command_failed", f"{argv[0]} exited {rc}")
        return rc


class ResumeAndRetryTest(unittest.TestCase):
    """The door's own rules: grants live up to 900 s local and 24 h cloud, one device key per pairing, a repeated ack
    answers the first result; and the answers that get lost on the way."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_grants_of_the_contract_lifetimes_are_accepted_and_longer_ones_refused(self):
        with FakeDoor() as door:  # the loopback door issues 900 s local grants, as the contract does
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["state"], "done")
        r2 = Root()
        try:
            with FakeDoor() as door:
                def long(g):
                    g["expiresAt"] = iso(utcnow() + _dt.timedelta(hours=2))
                    return g
                door.grant_hook = long
                r2.put_seed(seed_for(door))
                fb(r2).run()
                door.confirm(read_json(r2.paths.pending)["userCode"])
                self.assertEqual(fb(r2, consent=lambda g: True).run()["code"], "grant_invalid")
        finally:
            r2.close()

    def test_a_denied_local_pairing_asks_again_with_a_new_device_key(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            first = read_json(self.r.paths.pending)
            door.confirm(first["userCode"], approve=False)
            self.assertEqual(fb(self.r).run()["code"], "pairing_denied")
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")  # a new request, not a refusal
            second = read_json(self.r.paths.pending)
            self.assertNotEqual(first["fingerprint"], second["fingerprint"])
            door.confirm(second["userCode"])
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["state"], "done")

    def test_a_lost_request_answer_is_resumed_by_polling_the_same_request(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            door.drop_reply.add("request")
            self.assertEqual(fb(self.r).run()["code"], "door_unreachable")
            pending = read_json(self.r.paths.pending)
            self.assertEqual(len(door.requests), 1)
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")
            self.assertEqual(len(door.requests), 1, "no second request")
            self.assertEqual(read_json(self.r.paths.pending)["requestId"], pending["requestId"])
            door.confirm(pending["userCode"])
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["state"], "done")

    def test_a_lost_ack_answer_on_a_cloud_vm_is_repeated_and_the_vm_pairs(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            door.drop_reply.add("ack")
            self.assertEqual(fb(self.r).run()["code"], "door_unreachable")
            self.assertIsNone(read_json(self.r.paths.instance))
            out = fb(self.r).run()
            self.assertEqual(out["state"], "done", out)
            rid = next(iter(door.requests))
            self.assertEqual(door.requests[rid]["acks"], 1, "the door counted one ack, answered twice")
            self.assertEqual(read_json(self.r.paths.instance)["instanceId"],
                             door.clouds[seed["pairing"]["cloudId"]]["instanceId"])

    def test_a_cloud_retry_after_a_lost_pending_adopts_the_doors_live_request(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            fb(self.r).run()
            first = read_json(self.r.paths.pending)["requestId"]
            self.r.paths.pending.unlink()  # the machine lost its pending file; its key and the cloud's pin remain
            fb(self.r).run()
            self.assertEqual(read_json(self.r.paths.pending)["requestId"], first)
            door.confirm_cloud(seed["pairing"]["cloudId"])
            self.assertEqual(fb(self.r).run()["state"], "done")

    def test_sealed_items_and_a_bad_image_digest_are_refused(self):
        from fabric_instance import pairing
        with FakeDoor() as door:
            def sealed(g):
                g["sealed"] = [{"kind": "x"}]
                return g
            door.grant_hook = sealed
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["code"], "grant_invalid")
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            with self.assertRaises(LayerError) as cm:
                pairing.start(self.r.paths, seed_for(door), None, key, image_digest="sha256:short")
            self.assertEqual(cm.exception.code, "image_digest")

    def test_the_door_call_never_follows_a_redirect(self):
        import http.server
        import threading
        from fabric_instance.door import Door
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(LayerError):
                Door(f"http://127.0.0.1:{srv.server_address[1]}").request({"schema": "x"}, provision_secret="s" * 30)
            self.assertEqual([p for p, _ in seen], ["/v1/instances/pairings"], "the redirect was not followed")
        finally:
            srv.shutdown()
            srv.server_close()


class CloneAndVolumeTest(unittest.TestCase):
    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def _generalise(self):
        rc = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "generalise"],
                            capture_output=True, text=True).returncode
        self.assertEqual(rc, 0)

    def test_generalise_clears_identity_and_the_seed_keys_and_identity_runs_before_any_seed(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r).run()["code"], "consent_pending")
            self.assertEqual(consent_cli(self.r), 0)
            self.assertEqual(fb(self.r).run()["state"], "done")
        os.environ.setdefault("FABRIC_INSTANCE_USER", "fabric")
        ak = self.r.root / "home/fabric/.ssh/authorized_keys"
        ak.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwnImage image-user\n" + ak.read_text())
        (self.r.root / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")
        (self.r.root / "etc/ssh").mkdir(parents=True, exist_ok=True)
        (self.r.root / "etc/ssh/ssh_host_ed25519_key").write_text("build host key")
        self._generalise()
        self.assertEqual((self.r.root / "etc/machine-id").read_text(), "")
        self.assertEqual(list((self.r.root / "etc/ssh").glob("ssh_host_*")), [])
        self.assertEqual(ak.read_text(), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwnImage image-user\n")
        for name in ("machine-salt", "sent-nonces.json", "ssh-keys-added.json"):
            self.assertFalse((self.r.paths.state / name).exists(), name)
        # the clone boots with no seed at all: identity still runs (first), the build's machine-id never comes back
        (self.r.root / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")  # as if restored
        (self.r.media / "fabric-node-seed.json").unlink()  # the build's seed drive is not attached to the clone
        runner = DryRunner(present={"systemd-machine-id-setup", "ssh-keygen", "systemctl"})
        out = fb(self.r, runner=runner).run()
        self.assertEqual((out["at_step"], out["code"]), ("seed", "no_seed"))
        self.assertEqual((self.r.root / "etc/machine-id").read_text(), "")  # handed to systemd-machine-id-setup
        self.assertIn(["systemd-machine-id-setup"], runner.calls)
        self.assertFalse(self.r.paths.generic_marker.exists())

    def test_a_failed_enrolment_defers_the_volume_and_pairing_goes_on(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            (self.r.root / "dev").mkdir(parents=True, exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            tools = {"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}
            runner = FailRunner(present=tools, fail={"systemd-cryptenroll"})
            self.assertEqual(fb(self.r, runner=runner).run()["at_step"], "pair")
            heads = [c[:2] for c in runner.calls]
            self.assertEqual(heads[0], ["cryptsetup", "close"], "a stale mapping is closed first")
            self.assertEqual(read_json(self.r.paths.state / "data-volume.json")["reason"], "setup-failed")
            self.assertFalse(list((self.r.root / "run/fabric-instance").rglob("*.key")))

    def test_encrypted_is_reported_only_when_the_volume_is_mounted(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            (self.r.root / "dev").mkdir(parents=True, exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            runner = FailRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}, rc={"mountpoint": 1})
            fb(self.r, runner=runner).run()
            rec = read_json(self.r.paths.state / "data-volume.json")
            self.assertEqual((rec["state"], rec["reason"]), ("deferred", "not-mounted"))

    def test_the_cadence_drop_in_replaces_the_default_and_follows_the_door(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret()))
            seed = read_json(self.r.media / "fabric-node-seed.json")
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            self.assertEqual(fb(self.r).run()["state"], "done")
            dropin = self.r.root / beacon_mod.CADENCE_DROPIN
            self.assertEqual(dropin.read_text(), "[Timer]\nOnUnitActiveSec=\nOnBootSec=2min\nOnUnitActiveSec=120s\n")
            door.cadence = 600
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            out = beacon_mod.send(self.r.paths, key)
            self.assertTrue(out["cadenceChanged"])
            self.assertIn("OnUnitActiveSec=600s", dropin.read_text())


class SecondReviewTest(unittest.TestCase):
    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def _paired_cloud(self, door):
        seed = seed_for(door, "cloud", secret=new_secret())
        self.r.put_seed(seed)
        fb(self.r).run()
        door.confirm_cloud(seed["pairing"]["cloudId"])
        self.assertEqual(fb(self.r).run()["state"], "done")
        return seed

    def test_a_read_only_timer_folder_never_loses_the_doors_answer(self):
        with FakeDoor() as door:
            self._paired_cloud(door)
            dropin = self.r.root / beacon_mod.CADENCE_DROPIN
            door.cadence, door.desired = 600, "paused"
            os.chmod(dropin, 0o444)
            os.chmod(dropin.parent, 0o555)  # as under ProtectSystem=strict without the unit's ReadWritePaths
            try:
                key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
                out = beacon_mod.send(self.r.paths, key)
            finally:
                os.chmod(dropin.parent, 0o755)
                os.chmod(dropin, 0o644)
            self.assertEqual((out["state"], out["cadenceChanged"]), ("paused", False))
            local = read_json(self.r.paths.instance)
            self.assertEqual((local["state"], local["cadenceSeconds"]), ("paused", 600))
        unit = (LAYER / "system/fabric-instance-beacon.service").read_text()
        self.assertIn("-/etc/systemd/system/fabric-instance-beacon.timer.d", unit)

    def test_an_ack_refused_for_good_starts_over_instead_of_repeating_forever(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            first = read_json(self.r.paths.pending)
            door.confirm(first["userCode"])
            rid = first["requestId"]
            real = door.requests[rid]
            out = fb(self.r, consent=lambda g: (real.__setitem__("state", "expired") or True)).run()
            self.assertEqual(out["code"], "gone", out)  # the door's 410 for an expired grant
            self.assertIsNone(read_json(self.r.paths.pending))
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")  # a new request with a new key
            self.assertNotEqual(read_json(self.r.paths.pending)["fingerprint"], first["fingerprint"])

    def test_a_grant_that_expires_while_the_person_decides_is_not_acknowledged(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            later = lambda: utcnow() + _dt.timedelta(seconds=901)
            out = fb(self.r, consent=lambda g: True, now=later).run()
            self.assertEqual(out["code"], "grant_expired")
            self.assertEqual([r.get("acks", 0) for r in door.requests.values()], [0])
            self.assertIsNone(read_json(self.r.paths.pending))

    def test_a_cloud_refused_for_good_never_sends_its_secret_again(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            seed["pairing"]["provisioningSecret"] = new_secret()  # not the order's secret
            self.r.put_seed(seed)
            self.assertEqual(fb(self.r).run()["code"], "cloud_claim_failed")
            self.assertNotIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            calls = len(door.calls) + len(door.requests)
            out = fb(self.r).run()
            self.assertEqual(out["code"], "cloud_claim_failed")
            self.assertEqual(len(door.calls) + len(door.requests), calls, "nothing sent")

    def test_a_seed_never_formats_a_device_that_holds_anything(self):
        with FakeDoor() as door:
            for rc, state in ((0, "deferred"), (2, "encrypted")):
                r = Root()
                try:
                    r.put_seed(seed_for(door, "cloud", secret=new_secret(), dataVolume={"device": "/dev/vdb"}))
                    (r.root / "dev").mkdir(parents=True, exist_ok=True)
                    (r.root / "dev/tpmrm0").write_text("")
                    runner = FailRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"},
                                        rc={"blkid": rc})
                    fb(r, runner=runner).run()
                    self.assertEqual(read_json(r.paths.state / "data-volume.json")["state"], state)
                    formatted = any(c[:2] == ["cryptsetup", "luksFormat"] for c in runner.calls)
                    self.assertEqual(formatted, rc == 2)
                finally:
                    r.close()

    def test_an_unattended_consent_binds_once(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            self.assertEqual(consent_cli(self.r), 1, "nothing to accept before the machine names the account")
            self.assertNotIn("psp_fixture0001", self.r.paths.issue.read_text())
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r).run()["code"], "consent_pending")
            self.assertIn("account psp_fixture0001 (personal, role owner)", self.r.paths.issue.read_text())
            self.assertEqual(consent_cli(self.r, account="psp_someone_else"), 1, "another account is never accepted")
            self.assertFalse((self.r.paths.state / "consent").exists())
            self.assertEqual(consent_cli(self.r), 0)
            self.assertEqual(fb(self.r).run()["state"], "done")
            self.assertFalse((self.r.paths.state / "consent").exists())

    def test_generalise_drops_a_left_seed_and_a_crash_after_pairing_leaves_no_secret(self):
        with FakeDoor() as door:
            seed = self._paired_cloud(door)
            copy = read_json(self.r.paths.seed_copy)
            copy["pairing"]["provisioningSecret"] = seed["pairing"]["provisioningSecret"]  # as if the drop never ran
            write = __import__("fabric_instance.core", fromlist=["write_json"]).write_json
            write(self.r.paths.seed_copy, copy)
            (self.r.paths.steps / "pair").unlink()
            (self.r.paths.steps / "done").unlink()
            fb(self.r).run()
            self.assertNotIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
        self.r.paths.etc_seed.parent.mkdir(parents=True, exist_ok=True)
        self.r.paths.etc_seed.write_text("{}")
        rc = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "generalise"],
                            capture_output=True, text=True).returncode
        self.assertEqual(rc, 0)
        self.assertFalse(self.r.paths.etc_seed.exists())


class ThirdReviewTest(unittest.TestCase):
    """A failing or busy door never ends a claim; a cloud VM asks before the slow steps; agents set up per user."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_a_door_error_keeps_the_claim_and_the_secret(self):
        from fabric_instance.door import Door
        for status, body in ((503, b""), (502, b"<html>bad gateway</html>"), (429, b'{"error":{"code":"rate_limited"}}'),
                             (302, b"")):
            self.assertEqual(Door._refused(status, {}).code, "door_unreachable", status)
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            door.fail_next = {"request": 503}
            out = fb(self.r).run()  # the 503 kept the request from the door: the early step asks again, keeps all
            self.assertEqual(out["code"], "pairing_timeout", out)
            self.assertEqual(len(door.requests), 1)
            self.assertIsNone(read_json(self.r.paths.state / "pairing-failed.json"))
            self.assertIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            door.fail_next = {"ack": 502}
            self.assertEqual(fb(self.r).run()["code"], "door_unreachable")
            self.assertTrue(read_json(self.r.paths.pending)["ack"], "the recorded ack is kept for the retry")
            self.assertEqual(fb(self.r).run()["state"], "done")

    def test_a_cloud_vm_asks_before_installing_agents(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            seen = []

            class Watch(DryRunner):
                def output(self, argv):
                    seen.append(len(door.requests))  # requests the door had when the first agent was looked up
                    return super().output(argv)

            fb(self.r, runner=Watch(present={"omarchy-install-ai-cli"})).run()
            self.assertEqual(seen[0], 1)

    def test_a_second_pair_with_another_seed_is_refused_plainly(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            other = self.r.root / "other-seed.json"
            other.write_text(json.dumps(seed_for(door, hostname="another-name")))
            p = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "pair", "--seed",
                                str(other), "--max-wait", "0"], capture_output=True, text=True,
                               env=dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media)))
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("fabric-instance reset", p.stderr)
            self.assertNotIn("generalise", p.stderr)
            self.assertFalse(self.r.paths.etc_seed.exists())


class FourthReviewTest(unittest.TestCase):
    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_a_proxy_page_on_403_or_410_is_not_the_doors_answer(self):
        import http.server
        import threading
        from fabric_instance.door import Door

        class H(http.server.BaseHTTPRequestHandler):
            status = 403

            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"<html>blocked</html>"
                self.send_response(H.status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            for status in (403, 410):
                H.status = status
                with self.assertRaises(LayerError) as cm:
                    Door(f"http://127.0.0.1:{srv.server_address[1]}", key).poll("01MA1FCD0R4ZS26KRQ0000000A")
                self.assertEqual(cm.exception.code, "door_unreachable", status)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_an_address_mismatch_keeps_the_cloud_claim(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            door.fail_next = {"request": 403}
            door.fail_body = {"error": {"code": "forbidden", "message": "address_mismatch: not the VM's address"}}
            fb(self.r).run()
            self.assertIsNone(read_json(self.r.paths.state / "pairing-failed.json"))
            self.assertIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            self.assertEqual(fb(self.r).run()["state"], "done")

    def test_one_first_boot_at_a_time(self):
        import fcntl
        self.r.paths.state.mkdir(parents=True, exist_ok=True)
        with open(self.r.paths.state / "firstboot.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            out = fb(self.r).run()
        self.assertEqual(out["code"], "busy")
        self.assertFalse(self.r.paths.device_key.exists(), "nothing ran while another run held the lock")

    def test_the_unit_stops_retrying_a_claim_refused_for_good(self):
        unit = (LAYER / "system/fabric-instance-firstboot.service").read_text()
        self.assertIn("RestartPreventExitStatus=65", unit)
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            seed["pairing"]["provisioningSecret"] = new_secret()
            self.r.put_seed(seed)
            p = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "firstboot",
                                "--max-wait", "0"], capture_output=True, text=True,
                               env=dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media)))
            self.assertEqual(p.returncode, 65, p.stdout + p.stderr)

    def test_cidata_is_mounted_under_the_private_folder(self):
        unit = (LAYER / "system/fabric-instance-cidata.service").read_text()
        self.assertIn("mkdir -p -m 0700 /run/fabric-instance/private", unit)
        self.assertIn("/run/fabric-instance/private/cidata", unit)


class FifthReviewTest(unittest.TestCase):
    """The independent judge's probes at a434b2d4 and fb37e2ce: P8 (a lost request answer hid the code), P17 (an ack
    the door refused was repeated forever) and the cadence drop-in that dropped the timer's OnBootSec."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_a_lost_request_answer_still_shows_the_code_once_the_door_answers(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            door.drop_reply.add("request")
            self.assertEqual(fb(self.r).run()["code"], "door_unreachable")
            self.assertFalse(self.r.paths.issue.exists(), "no code before the door is known to hold the request")
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")
            pending = read_json(self.r.paths.pending)
            self.assertTrue(pending["sent"])
            self.assertIn(pending["userCode"], self.r.paths.issue.read_text())
            self.assertIn(pending["userCode"], (self.r.paths.run_dir / "pairing.txt").read_text())
            door.confirm(pending["userCode"])
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["state"], "done")
            self.assertFalse(self.r.paths.issue.exists())

    def test_a_reboot_that_cleared_run_shows_the_code_again(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            (self.r.paths.run_dir / "pairing.txt").unlink()
            fb(self.r).run()
            self.assertTrue((self.r.paths.run_dir / "pairing.txt").is_file())

    def _refuse_ack(self, status, payload):
        from fabric_instance.door import Door
        real = Door.ack

        def refused(door_self, rid, msg):
            raise Door._refused(status, payload)
        Door.ack = refused
        self.addCleanup(setattr, Door, "ack", real)

    def test_an_ack_the_door_refuses_starts_over_with_a_new_key(self):
        for status, payload, code in ((404, {}, "http_404"), (403, {"error": {"code": "forbidden"}}, "forbidden"),
                                      (401, {"error": {"code": "unauthorised"}}, "unauthorised"),
                                      (409, {"error": {"code": "conflict"}}, "conflict")):
            with self.subTest(status=status, code=code):
                r = Root()
                try:
                    with FakeDoor() as door:
                        r.put_seed(seed_for(door))
                        fb(r).run()
                        first = read_json(r.paths.pending)
                        door.confirm(first["userCode"])
                        from fabric_instance.door import Door
                        real = Door.ack
                        Door.ack = lambda s_, rid, msg, _e=Door._refused(status, payload): (_ for _ in ()).throw(_e)
                        try:
                            self.assertEqual(fb(r, consent=lambda g: True).run()["code"], code)
                        finally:
                            Door.ack = real
                        self.assertIsNone(read_json(r.paths.pending), "the refused ack is not kept")
                        self.assertEqual(fb(r).run()["code"], "pairing_timeout")  # asked again, not repeated
                        second = read_json(r.paths.pending)
                        self.assertNotEqual(second["fingerprint"], first["fingerprint"])
                        self.assertEqual(len(door.requests), 2)
                        door.confirm(second["userCode"])
                        self.assertEqual(fb(r, consent=lambda g: True).run()["state"], "done")
                finally:
                    r.close()

    def test_a_proxy_page_on_the_ack_keeps_it_for_the_next_run(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            door.fail_next = {"ack": 403}  # an empty body: not the door's JSON
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["code"], "door_unreachable")
            self.assertTrue(read_json(self.r.paths.pending).get("ack"), "the ack is kept and repeated")
            self.assertEqual(fb(self.r).run()["state"], "done")
            self.assertEqual(len(door.requests), 1)

    def test_a_cloud_ack_refused_without_a_final_code_keeps_the_secret(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            door.fail_next = {"ack": 409}
            door.fail_body = {"error": {"code": "conflict", "message": "try again"}}
            self.assertEqual(fb(self.r).run()["code"], "conflict")
            self.assertIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            self.assertIsNone(read_json(self.r.paths.state / "pairing-failed.json"))
            self.assertEqual(fb(self.r).run()["state"], "done")  # the door answers the live pairing again

    def test_the_cadence_drop_in_keeps_the_units_boot_trigger(self):
        import re
        unit = (LAYER / "system/fabric-instance-beacon.timer").read_text()
        boot = re.search(r"^OnBootSec=(\S+)$", unit, re.M).group(1)
        self.assertEqual(boot, beacon_mod.BOOT_DELAY)
        self.r.paths.root.mkdir(parents=True, exist_ok=True)
        beacon_mod.write_cadence(self.r.paths, 300)
        lines = (self.r.root / beacon_mod.CADENCE_DROPIN).read_text().splitlines()
        # every list trigger of the unit is stated again after the empty reset
        reset = lines.index("OnUnitActiveSec=")
        for key in ("OnBootSec", "OnUnitActiveSec"):
            self.assertTrue(any(l.startswith(key + "=") and l != key + "=" for l in lines[reset + 1:]), key)
        for key in re.findall(r"^(On\w+)=", unit, re.M):
            self.assertTrue(any(l.startswith(key + "=") and l != key + "=" for l in lines[reset + 1:]), key)


class FifthRoundTest(unittest.TestCase):
    """Independent review round 5 at 72f7ba9f."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_a_consent_never_carries_over_to_another_request(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            first = read_json(self.r.paths.pending)
            door.confirm(first["userCode"])
            self.assertEqual(fb(self.r).run()["code"], "consent_pending")
            self.assertEqual(consent_cli(self.r), 0)
            door.requests[first["requestId"]]["state"] = "denied"  # the request ends before the next run
            self.assertEqual(fb(self.r).run()["code"], "pairing_denied")
            self.assertFalse((self.r.paths.state / "consent").exists(), "the consent goes with its request")
            fb(self.r).run()
            second = read_json(self.r.paths.pending)
            door.confirm(second["userCode"])  # someone else types the next code
            self.assertEqual(fb(self.r).run()["code"], "consent_pending")
            self.assertIsNone(read_json(self.r.paths.instance))
            self.assertEqual(door.instances, {})

    def test_an_old_consent_file_accepts_nothing(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            self.r.paths.state.mkdir(parents=True, exist_ok=True)
            (self.r.paths.state / "consent").write_text("yes")
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r).run()["code"], "consent_pending")

    def test_a_consent_goes_with_a_grant_that_expired_before_use(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            fb(self.r).run()
            consent_cli(self.r)
            late = lambda: utcnow() + _dt.timedelta(hours=1)
            self.assertTrue((self.r.paths.state / "consent").exists())
            self.assertEqual(fb(self.r, now=late).run()["code"], "grant_expired")
            self.assertEqual(door.instances, {})
            self.assertFalse((self.r.paths.state / "consent").exists(), "the consent went with its expired grant")

    def test_ssh_is_keys_only_whatever_the_image_says(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret()))
            fb(self.r).run()
            from fabric_instance import firstboot as fbm
            text = (self.r.root / fbm.SSHD_DROPIN).read_text()
            for line in ("PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no",
                         "AuthenticationMethods publickey"):
                self.assertIn(line, text.splitlines())
            self.assertTrue(fbm.SSHD_DROPIN.rsplit("/", 1)[1] < "10-omarchy-hardening.conf")

    def test_sshd_is_not_opened_when_keys_only_cannot_be_read_back(self):
        import unittest.mock as mock
        from fabric_instance import firstboot as fbm

        class Live(DryRunner):
            answer = "passwordauthentication yes\n"

            def output(self, argv):
                self.calls.append(list(argv))
                return self.answer

        class LiveBoot(fbm.Firstboot):
            def live(self):
                return True
        os.environ.setdefault("FABRIC_INSTANCE_USER", "fabric")
        for answer, opened in (("passwordauthentication yes\n", False),
                               ("\n".join(fbm.SSHD_EXPECT) + "\nport 22\n", True)):
            runner = Live(present={"sshd", "systemctl", "ufw"})
            runner.answer = answer
            f = LiveBoot(self.r.paths, runner=runner)
            f.seed = {"ssh": {"authorizedKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBy test"]}}
            with mock.patch.object(fbm.pwd, "getpwnam", return_value=None):
                f.step_ssh()
            self.assertIn(["sshd", "-T"], runner.calls)
            self.assertEqual(bool([c for c in runner.calls if c[:2] == ["systemctl", "enable"]]), opened, answer)
            self.assertEqual(bool([c for c in runner.calls if c[:1] == ["ufw"]]), opened, answer)

    def test_a_poll_refused_as_forbidden_keeps_the_cloud_claim(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            fb(self.r).run()
            from fabric_instance.door import Door
            real = Door.poll
            Door.poll = lambda s_, rid: (_ for _ in ()).throw(LayerError("forbidden", "address_mismatch"))
            try:
                self.assertEqual(fb(self.r).run()["code"], "forbidden")
            finally:
                Door.poll = real
            self.assertIsNone(read_json(self.r.paths.state / "pairing-failed.json"))
            self.assertIn("provisioningSecret", read_json(self.r.paths.seed_copy)["pairing"])
            door.confirm_cloud(seed["pairing"]["cloudId"])
            self.assertEqual(fb(self.r).run()["state"], "done")

    def test_a_403_forbidden_on_the_poll_is_not_a_denial(self):
        import http.server
        import threading
        from fabric_instance.door import Door

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = json.dumps({"error": {"code": "forbidden", "message": "address_mismatch"}}).encode()
                self.send_response(403)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            with self.assertRaises(LayerError) as cm:
                Door(f"http://127.0.0.1:{srv.server_address[1]}", key).poll("01MA1FCD0R4ZS26KRQ0000000A")
            self.assertEqual(cm.exception.code, "forbidden")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_the_early_cloud_request_is_retried_before_the_slow_steps(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            from fabric_instance.door import Door
            real, tries = Door.request, []

            def flaky(s_, msg, provision_secret=None):
                tries.append(1)
                if len(tries) < 3:
                    raise LayerError("door_unreachable", "dns not ready")
                return real(s_, msg, provision_secret=provision_secret)
            Door.request = flaky
            slept = []
            try:
                fb(self.r, sleep=slept.append).run()
            finally:
                Door.request = real
            self.assertEqual(len(tries), 3)
            self.assertEqual(len(door.requests), 1)
            self.assertTrue(read_json(self.r.paths.pending)["sent"])
            self.assertEqual(slept[:2], [5, 10])
            rows = [json.loads(l) for l in self.r.paths.journal.read_text().splitlines()]
            steps = [r["step"] for r in rows if r.get("state") == "done"]
            self.assertLess(steps.index("request"), steps.index("datavolume"))

    def test_a_cut_off_state_file_is_a_named_failure_and_a_broken_pending_is_asked_again(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            self.r.paths.pending.write_text("")  # a power loss before the data reached the disk
            out = fb(self.r).run()
            self.assertEqual(out["code"], "pairing_timeout", out)  # asked again with a new request
            self.assertTrue(self.r.paths.pending.with_name(self.r.paths.pending.name + ".corrupt").exists())
            self.r.paths.seed_copy.write_text("{")
            out = fb(self.r).run()
            self.assertEqual((out["state"], out["code"]), ("failed", "state_corrupt"))

    def test_a_cut_data_volume_run_makes_its_own_volume_again(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret(), dataVolume={"device": "/dev/vdb", "sizeGb": 8})
            self.r.put_seed(seed)
            (self.r.root / "dev").mkdir(exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            self.r.paths.state.mkdir(parents=True, exist_ok=True)
            from fabric_instance.core import write_json
            write_json(self.r.paths.state / "data-volume.json", {"state": "formatting", "target": "/dev/vdb"})
            runner = FailRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}, rc={"blkid": 0})
            fb(self.r, runner=runner).run()
            self.assertIn("luksFormat", [c[1] for c in runner.calls if c[0] == "cryptsetup" and len(c) > 1])
            other = Root()
            try:
                other.put_seed(seed)
                (other.root / "dev").mkdir(exist_ok=True)
                (other.root / "dev/tpmrm0").write_text("")
                r2 = FailRunner(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}, rc={"blkid": 0})
                fb(other, runner=r2).run()
                self.assertEqual(read_json(other.paths.state / "data-volume.json")["reason"], "device-not-blank")
            finally:
                other.close()

    def test_firstboot_orders_after_time_sync_and_generalise_drops_the_agent_record(self):
        unit = (LAYER / "system/fabric-instance-firstboot.service").read_text()
        self.assertRegex(unit, r"(?m)^After=.*time-sync\.target")
        self.assertRegex(unit, r"(?m)^Wants=.*time-sync\.target")
        self.r.paths.state.mkdir(parents=True, exist_ok=True)
        (self.r.paths.state / "agents.json").write_text("{}")
        from fabric_instance import cli
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["--root", str(self.r.root), "generalise"])
        self.assertFalse((self.r.paths.state / "agents.json").exists())

    def test_seed_fields_refuse_a_trailing_newline(self):
        with FakeDoor() as door:
            seed = seed_for(door)
            seed["hostname"] = "vm-1\n"
            self.assertTrue(validate_seed(seed))

    def test_a_server_error_on_a_local_ack_keeps_the_grant_and_the_code(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            p = read_json(self.r.paths.pending)
            door.confirm(p["userCode"])
            door.fail_next = {"ack": 503}  # over the wire, empty body
            self.assertEqual(fb(self.r, consent=lambda g: True).run()["code"], "door_unreachable")
            from fabric_instance.door import Door
            real = Door.ack
            Door.ack = lambda s_, rid, msg: (_ for _ in ()).throw(LayerError("http_503", "refused"))
            try:  # a 5xx under any name is never the door's decision
                self.assertEqual(fb(self.r).run()["code"], "http_503")
            finally:
                Door.ack = real
            self.assertEqual(read_json(self.r.paths.pending)["userCode"], p["userCode"])
            self.assertEqual(fb(self.r).run()["state"], "done")
            self.assertEqual(len(door.requests), 1)


class SixthRoundTest(unittest.TestCase):
    """Independent review round 6 at 2cce366f."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def test_pair_shows_the_code_before_it_waits(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            said = []

            def sleep(_s):
                self.assertTrue(said and "enter code" in said[0], "the code is shown before the first wait")
                raise LayerError("pairing_timeout", "stop the test wait")
            out = fb(self.r, announce=said.append, max_wait_s=60, sleep=sleep).run()
            self.assertEqual(out["code"], "pairing_timeout")
            self.assertIn(read_json(self.r.paths.pending)["userCode"], said[0])

    def test_the_offer_names_the_owner_and_consent_needs_it_without_a_terminal(self):
        from fabric_instance import cli
        import contextlib
        import io
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            said = []
            self.assertEqual(fb(self.r, announce=said.append).run()["code"], "consent_pending")
            self.assertIn("psp_fixture0001", said[-1])
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = cli.main(["--root", str(self.r.root), "consent"])  # stdin is not a terminal here
            self.assertEqual(rc, 1)
            self.assertIn("--account", err.getvalue())
            self.assertFalse((self.r.paths.state / "consent").exists())
            st = cli._status(self.r.paths)
            self.assertEqual(st["pairing"]["offer"]["owner"], "psp_fixture0001")

    def test_a_seed_step_cut_after_the_copy_resumes(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            src = self.r.put_seed(seed, where="etc")
            from fabric_instance.core import write_json
            write_json(self.r.paths.seed_copy, seed)
            src.unlink()  # the run was cut here: copy made, outside copy gone, step not marked
            os.environ["FABRIC_INSTANCE_SEED_DIRS"] = str(self.r.root / "nowhere")
            out = fb(self.r).run()
            self.assertNotEqual(out.get("at_step"), "seed", out)
            self.assertTrue((self.r.paths.steps / "seed").exists())

    def test_a_crash_after_the_instance_record_cleans_up_on_the_next_run(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            fb(self.r).run()
            door.confirm_cloud(seed["pairing"]["cloudId"])
            self.assertEqual(fb(self.r).run()["state"], "done")
            from fabric_instance.core import write_json
            write_json(self.r.paths.pending, {"requestId": "x", "mode": "cloud", "userCode": "AAAA-AAAA",
                                              "fingerprint": "f", "confirmAt": door.url})
            self.r.paths.issue.parent.mkdir(parents=True, exist_ok=True)
            self.r.paths.issue.write_text("Fabric: stale\n")
            (self.r.paths.steps / "pair").unlink()
            (self.r.paths.steps / "done").unlink()
            fb(self.r).run()
            self.assertFalse(self.r.paths.pending.exists())
            self.assertFalse(self.r.paths.issue.exists())

    def test_a_cloud_retry_that_adopts_the_doors_request_shows_no_wrong_code(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            self.r.put_seed(seed)
            door.drop_reply.add("request")
            from fabric_instance.door import Door
            real, calls = Door.request, []

            def once_unreachable(s_, msg, provision_secret=None):
                calls.append(1)
                return real(s_, msg, provision_secret=provision_secret)
            Door.request = once_unreachable
            try:
                fb(self.r).run()
            finally:
                Door.request = real
            self.assertEqual(len(door.requests), 1)
            pending = read_json(self.r.paths.pending)
            self.assertIsNone(pending["userCode"])
            self.assertNotIn("code ", self.r.paths.issue.read_text())

    def test_status_without_root_says_so_plainly(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
        os.chmod(self.r.paths.pending, 0)
        try:
            p = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "status"],
                               capture_output=True, text=True)
        finally:
            os.chmod(self.r.paths.pending, 0o600)
        if os.geteuid() == 0:
            self.skipTest("root reads every file")
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("no_access", p.stderr)
        self.assertNotIn("Traceback", p.stderr)

    def test_a_running_sshd_is_reloaded_on_the_keys_only_settings(self):
        import unittest.mock as mock
        from fabric_instance import firstboot as fbm

        class Live(DryRunner):
            def output(self, argv):
                self.calls.append(list(argv))
                return "\n".join(fbm.SSHD_EXPECT) + "\n"

        class LiveBoot(fbm.Firstboot):
            def live(self):
                return True
        runner = Live(present={"sshd", "systemctl"})
        f = LiveBoot(self.r.paths, runner=runner)
        f.seed = {"ssh": {"authorizedKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBy test"]}}
        with mock.patch.object(fbm.pwd, "getpwnam", return_value=None):
            f.step_ssh()
        self.assertIn(["systemctl", "reload-or-restart", "sshd.service"], runner.calls)

    def test_the_request_carries_the_seeds_hostname(self):
        from fabric_instance import firstboot as fbm
        self.assertLess(fbm.STEPS.index("hostname"), fbm.STEPS.index("request"))


class SeventhRoundTest(unittest.TestCase):
    """Independent review round 7 at e747a40c."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None):
        env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media))
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=env, timeout=120, input=stdin)

    def test_status_names_the_account_once_the_code_was_entered(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            self.assertIn("enter it at", self.cli("status").stdout)
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            fb(self.r).run()
            out = self.cli("status").stdout
            self.assertIn("account psp_fixture0001 (personal, role owner)", out)
            self.assertIn("sudo fabric-instance consent --account psp_fixture0001", out)

    def test_a_grant_whose_shown_fields_break_the_contract_is_refused(self):
        for field, value in (("estate", "\x1b[2Jaccount psp_trusted"), ("owner", "psp_ok\nrole owner"),
                             ("subject", "anyone")):
            with self.subTest(field=field):
                r = Root()
                try:
                    with FakeDoor() as door:
                        def bad(g, f=field, v=value):
                            g["account"][f] = v
                            return g
                        door.grant_hook = bad
                        r.put_seed(seed_for(door))
                        fb(r).run()
                        door.confirm(read_json(r.paths.pending)["userCode"])
                        self.assertEqual(fb(r).run()["code"], "grant_invalid")
                        self.assertNotIn("\x1b", r.paths.issue.read_text())
                finally:
                    r.close()

    def test_pair_takes_a_local_seed_only(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door, "cloud", secret=new_secret())))
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            self.assertEqual(p.returncode, 1)
            self.assertIn("local seed only", p.stderr)
            self.assertEqual(door.requests, {})

    def test_pair_never_asks_for_a_code_already_entered(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            door.confirm(json.loads(self.cli("status", "--json").stdout)["pairing"]["userCode"])
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0", stdin="")  # no answer at the prompt
            self.assertNotIn("Enter code", p.stdout)
            self.assertNotIn("None", p.stdout.split("{")[0])

    def test_finish_without_a_consent_waits(self):
        from fabric_instance import pairing
        with FakeDoor() as door:
            seed = seed_for(door)
            self.r.put_seed(seed)
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            from fabric_instance.door import Door
            with self.assertRaises(LayerError) as cm:
                pairing.finish(self.r.paths, read_json(self.r.paths.seed_copy), Door(door.url, key), key,
                               max_wait_s=0, sleep=lambda s: None)
            self.assertEqual(cm.exception.code, "consent_pending")
            self.assertEqual(door.instances, {})

    def test_default_agent_is_selected_not_opened_and_a_local_machine_keeps_its_name(self):
        import unittest.mock as mock
        from fabric_instance import firstboot as fbm

        class LiveBoot(fbm.Firstboot):
            def live(self):
                return True
        runner = DryRunner(present={"omarchy-install-ai-cli", "omarchy-default-agent"})
        f = LiveBoot(self.r.paths, runner=runner)
        f.seed = {"mode": "local", "agents": ["claude"], "defaultAgent": "claude", "hostname": "renamed"}
        (self.r.root / "etc").mkdir(parents=True, exist_ok=True)
        (self.r.root / "etc/hostname").write_text("mine\n")
        with mock.patch.object(fbm.pwd, "getpwnam", return_value=None):
            f.step_agents()
            f.step_hostname()
        self.assertTrue([c for c in runner.calls if c[-3:] == ["omarchy-default-agent", "--select", "claude"]],
                        runner.calls)
        self.assertEqual((self.r.root / "etc/hostname").read_text(), "mine\n")

    def test_the_data_volume_device_is_named_by_uuid(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret(), dataVolume={"device": "/dev/vdb", "sizeGb": 8}))
            (self.r.root / "dev").mkdir(exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")

            class R(FailRunner):
                def output(self, argv):
                    if argv[:1] == ["blkid"]:
                        return "0b6f6c1e-3a52-4d6e-9d0a-2a6d1d4c9e11\n"
                    return DryRunner.output(self, argv)
            fb(self.r, runner=R(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}, rc={"blkid": 2})).run()
            tab = (self.r.root / "etc/crypttab").read_text()
            self.assertIn("fabric-data UUID=0b6f6c1e-3a52-4d6e-9d0a-2a6d1d4c9e11 none", tab)


class EighthRoundTest(unittest.TestCase):
    """Independent review round 8 at a4cbbf0b."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None):
        env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media))
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=env, timeout=120, input=stdin)

    def test_a_later_pair_run_says_the_code_before_it_waits(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            said = []

            def sleep(_s):
                self.assertTrue(said, "the waiting code is said before the first wait")
                raise LayerError("pairing_timeout", "stop the test wait")
            fb(self.r, announce=said.append, max_wait_s=60, sleep=sleep).run()
            self.assertIn(read_json(self.r.paths.pending)["userCode"], said[0])

    def test_no_answer_at_the_pair_prompt_keeps_waiting(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            door.confirm(json.loads(self.cli("status", "--json").stdout)["pairing"]["userCode"])
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0", stdin="")
            self.assertIn("nothing was refused", p.stdout)
            self.assertEqual([r.get("acks", 0) for r in door.requests.values()], [0], "nothing was refused")
            self.assertIsNotNone(read_json(self.r.paths.pending))

    def test_reset_forgets_an_unfinished_pairing_only(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            (self.r.root / "etc").mkdir(exist_ok=True)
            (self.r.root / "etc/machine-id").write_text("abc\n")
            (self.r.root / "etc/ssh").mkdir(exist_ok=True)
            (self.r.root / "etc/ssh/ssh_host_ed25519_key").write_text("k")
            self.assertEqual(self.cli("reset").returncode, 0)
            self.assertIsNone(read_json(self.r.paths.pending))
            self.assertFalse(self.r.paths.seed_copy.exists())
            self.assertFalse(self.r.paths.issue.exists())
            self.assertEqual((self.r.root / "etc/machine-id").read_text(), "abc\n")
            self.assertTrue((self.r.root / "etc/ssh/ssh_host_ed25519_key").exists())
            self.assertFalse((self.r.root / "etc/systemd/system/multi-user.target.wants").exists())
            self.r.put_seed(seed_for(door))
            self.assertEqual(fb(self.r).run()["code"], "pairing_timeout")
            self.assertEqual(len(door.requests), 2)
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            fb(self.r, consent=lambda g: True).run()
            p = self.cli("reset")
            self.assertEqual(p.returncode, 1)
            self.assertIn("paired", p.stderr)

    def test_the_code_is_readable_by_root_only(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            for f in (self.r.paths.issue, self.r.paths.run_dir / "pairing.txt"):
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, f)

    def test_a_proxy_404_page_on_the_poll_is_not_a_lost_request(self):
        import http.server
        import threading
        from fabric_instance.door import Door

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"<html>not here</html>"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            key = DeviceKey.load_or_create(self.r.paths.device_key, self.r.paths.kem_key)
            with self.assertRaises(LayerError) as cm:
                Door(f"http://127.0.0.1:{srv.server_address[1]}", key).poll("01MA1FCD0R4ZS26KRQ0000000A")
            self.assertEqual(cm.exception.code, "door_unreachable")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_a_door_url_with_control_characters_is_refused(self):
        with FakeDoor() as door:
            seed = seed_for(door)
            seed["pairing"]["platformUrl"] = "https://door.example/\x1b[2Jx"
            self.assertTrue(validate_seed(seed))

    def test_seed_keys_are_added_only_after_keys_only_is_read_back(self):
        import unittest.mock as mock
        from fabric_instance import firstboot as fbm

        class Live(DryRunner):
            def output(self, argv):
                self.calls.append(list(argv))
                return "passwordauthentication yes\n"

        class LiveBoot(fbm.Firstboot):
            def live(self):
                return True
        os.environ.setdefault("FABRIC_INSTANCE_USER", "fabric")
        f = LiveBoot(self.r.paths, runner=Live(present={"sshd", "systemctl"}))
        f.seed = {"ssh": {"authorizedKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBy test"]}}
        with mock.patch.object(fbm.pwd, "getpwnam", return_value=None):
            f.step_ssh()
        self.assertFalse((self.r.root / "home/fabric/.ssh/authorized_keys").exists())


class NinthRoundTest(unittest.TestCase):
    """Independent review round 9 at 438a0b2d."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None, env_extra=None):
        env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media), **(env_extra or {}))
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=env, timeout=120, input=stdin)

    def test_pair_takes_the_consent_given_with_the_consent_command(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            door.confirm(json.loads(self.cli("status", "--json").stdout)["pairing"]["userCode"])
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0", stdin="")
            self.assertEqual(p.returncode, 75, p.stdout)  # waiting for the person, not a failure
            self.assertEqual(self.cli("consent", "--account", "psp_fixture0001").returncode, 0)
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0", stdin="")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotIn("Accept?", p.stdout)
            self.assertTrue(read_json(self.r.paths.instance))

    def test_the_code_file_is_never_readable_by_others_even_for_a_moment(self):
        from fabric_instance import pairing
        seen = []
        real = os.replace

        def spy(src, dst):
            seen.append((Path(dst).name, stat.S_IMODE(os.stat(src).st_mode)))
            return real(src, dst)
        old = os.umask(0o022)
        try:
            pairing.os.replace = spy
            pairing.show_code(self.r.paths, {"mode": "local", "userCode": "ABCD-EFGH", "fingerprint": "f",
                                             "confirmAt": "https://door.example"})
        finally:
            pairing.os.replace = real
            os.umask(old)
        self.assertEqual(sorted(seen), [("fabric-instance.issue", 0o600), ("pairing.txt", 0o600)])
        self.assertEqual(stat.S_IMODE(self.r.paths.run_dir.stat().st_mode), 0o700)

    def test_the_seed_schema_takes_every_field_the_layer_takes(self):
        schema = json.loads((LAYER / "schemas/fabric-node-seed-instance.schema.json").read_text())
        self.assertIn("dataVolume", schema["properties"])
        with FakeDoor() as door:
            seed = seed_for(door, dataVolume={"device": "/dev/vdb", "sizeGb": 8})
            self.assertEqual(validate_seed(seed), [])
            self.assertEqual(sorted(set(seed) - set(schema["properties"])), [])

    def test_a_persons_machine_refuses_a_cloud_seed_from_a_drive(self):
        with FakeDoor() as door:
            seed = seed_for(door, "cloud", secret=new_secret())
            (self.r.media / "fabric-node-seed.json").write_text(json.dumps(seed))  # no image origin here
            out = fb(self.r).run()
            self.assertEqual((out["at_step"], out["code"]), ("seed", "cloud_seed_refused"))
            self.assertEqual(door.requests, {})
            self.assertFalse(self.r.paths.seed_copy.exists())

    def test_a_generalised_image_records_its_origin(self):
        self.r.paths.state.mkdir(parents=True, exist_ok=True)
        (self.r.root / "etc").mkdir(exist_ok=True)
        (self.r.root / "etc/machine-id").write_text("")
        self.r.paths.generic_marker.parent.mkdir(parents=True, exist_ok=True)
        self.r.paths.generic_marker.write_text("generic\n")
        fb(self.r).run()
        self.assertTrue(read_json(self.r.paths.state / "origin.json")["image"])

    def test_a_local_machine_changes_nothing_for_the_seed_before_consent(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, dataVolume={"device": "/dev/vdb", "sizeGb": 8}))
            (self.r.root / "dev").mkdir(exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            runner = FailRunner(present={"omarchy-install-ai-cli", "cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"},
                                rc={"blkid": 2})
            out = fb(self.r, runner=runner).run()
            self.assertEqual(out["at_step"], "pair")
            self.assertNotIn("ssh", out["steps"])
            self.assertNotIn("agents", out["steps"])
            self.assertFalse((self.r.root / "home/fabric/.ssh/authorized_keys").exists())
            self.assertFalse([c for c in runner.calls if c[:1] == ["pacman"]])
            self.assertFalse([c for c in runner.calls if c[:1] in (["cryptsetup"], ["mkfs.btrfs"], ["fallocate"])])
            self.assertFalse((self.r.root / "etc/crypttab").exists())
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r, runner=runner, consent=lambda g: True).run()["state"], "done")
            self.assertTrue((self.r.root / "home/fabric/.ssh/authorized_keys").exists())

    def test_the_instance_user_is_the_person_who_ran_sudo(self):
        text = (LAYER / "bin/fabric-instance").read_text()
        self.assertIn('FABRIC_INSTANCE_USER="${FABRIC_INSTANCE_USER:-${SUDO_USER:-fabric}}"', text)

    def test_reset_takes_back_the_old_seeds_keys_and_steps(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            from fabric_instance.core import write_json
            ak = self.r.root / "home/fabric/.ssh/authorized_keys"
            ak.parent.mkdir(parents=True)
            ak.write_text("ssh-ed25519 AAAAown mine\nssh-ed25519 AAAAseed old\n")
            write_json(self.r.paths.state / "ssh-keys-added.json", {"user": "fabric", "keys": ["ssh-ed25519 AAAAseed old"]})
            for st in ("ssh", "agents", "hostname"):
                (self.r.paths.steps / st).write_text("x")
            self.assertEqual(self.cli("reset").returncode, 0)
            self.assertEqual(ak.read_text(), "ssh-ed25519 AAAAown mine\n")
            for st in ("ssh", "agents", "hostname", "seed", "pair"):
                self.assertFalse((self.r.paths.steps / st).exists(), st)

    def test_console_text_carries_no_backslash_escapes(self):
        from fabric_instance import pairing
        pairing.show_code(self.r.paths, {"mode": "local", "userCode": "ABCD-EFGH", "fingerprint": "f",
                                         "confirmAt": "https://door.example", "offer": {
                                             "owner": "psp_abcdefgh", "subject": "personal", "role": "owner",
                                             "estate": "x\\e[2J\\e[1;1H", "instance": "vm"}})
        self.assertNotIn("\\", self.r.paths.issue.read_text())
        self.assertIn("\\", (self.r.paths.run_dir / "pairing.txt").read_text())

    def test_the_data_volume_device_refuses_a_trailing_newline(self):
        with FakeDoor() as door:
            self.assertTrue(validate_seed(seed_for(door, dataVolume={"device": "/dev/vdb\n"})))


class TenthRoundTest(unittest.TestCase):
    """Independent review round 10 at 7a476d12."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None, env_extra=None):
        env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media), **(env_extra or {}))
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=env, timeout=120, input=stdin)

    def test_reset_never_touches_a_cloud_vm_waiting_for_its_order(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret()))
            fb(self.r).run()
            key = self.r.paths.device_key.read_bytes()
            p = self.cli("reset")
            self.assertEqual(p.returncode, 1)
            self.assertIn("cloud VM", p.stderr)
            self.assertEqual(self.r.paths.device_key.read_bytes(), key)

    def test_pair_never_asks_for_a_code_the_door_may_not_hold(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            door.drop_reply.add("request")
            p = self.cli("pair", "--seed", str(seed_file), "--max-wait", "0")
            self.assertNotIn("Enter code", p.stdout)
            self.assertIn("has not answered yet", p.stdout)

    def test_pair_records_its_person_for_the_unit(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            env = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media), SUDO_USER="alice")
            env.pop("FABRIC_INSTANCE_USER", None)
            subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "pair", "--seed",
                            str(seed_file), "--max-wait", "0"], capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(read_json(self.r.paths.state / "instance-user.json"), {"user": "alice"})
            old = os.environ.get("FABRIC_INSTANCE_USER")
            os.environ["FABRIC_INSTANCE_USER"] = "fabric"  # what the unit's environment says
            try:
                self.assertEqual(fb(self.r).instance_user(), "alice")
            finally:
                if old is None:
                    os.environ.pop("FABRIC_INSTANCE_USER", None)
                else:
                    os.environ["FABRIC_INSTANCE_USER"] = old

    def test_the_doors_pace_is_bounded(self):
        from fabric_instance import pairing
        self.assertEqual(pairing._poll_interval("soon", 5.0), 5.0)
        self.assertEqual(pairing._poll_interval(float("nan"), 5.0), 5.0)
        self.assertEqual(pairing._poll_interval(10 ** 9, 5.0), pairing.POLL_MAX_S)
        self.assertEqual(pairing._poll_interval(0.01, 5.0), 1.0)
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            p = read_json(self.r.paths.pending)
            p["pollAfterSeconds"] = 10 ** 9
            from fabric_instance.core import write_json
            write_json(self.r.paths.pending, p)
            slept = []
            out = fb(self.r, max_wait_s=60, sleep=slept.append).run()
            self.assertEqual(out["code"], "pairing_timeout")
            self.assertLessEqual(sum(slept), 60)

    def test_a_failed_volume_leaves_no_image_file(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret()))
            (self.r.root / "dev").mkdir(exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            img = self.r.root / "var/lib/fabric-data.img"

            class R(FailRunner):
                def run(self, argv, check=True):
                    if argv[0] == "fallocate":
                        img.parent.mkdir(parents=True, exist_ok=True)
                        img.write_bytes(b"\0" * 16)
                    return FailRunner.run(self, argv, check)
            fb(self.r, runner=R(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"},
                                fail={"systemd-cryptenroll"})).run()
            self.assertEqual(read_json(self.r.paths.state / "data-volume.json")["reason"], "setup-failed")
            self.assertFalse(img.exists())

    def test_a_grant_with_a_malformed_instance_id_is_refused(self):
        with FakeDoor() as door:
            def bad(g):
                g["instanceId"] = "ins_\x1b[2J"
                return g
            door.grant_hook = bad
            self.r.put_seed(seed_for(door))
            fb(self.r).run()
            door.confirm(read_json(self.r.paths.pending)["userCode"])
            self.assertEqual(fb(self.r).run()["code"], "grant_invalid")


class EleventhRoundTest(unittest.TestCase):
    """Independent review round 11 at 09934d80 (PASS WITH FINDINGS, nothing blocking)."""

    def setUp(self):
        self.r = Root()

    def tearDown(self):
        self.r.close()

    def cli(self, *args, stdin=None, env=None):
        e = dict(os.environ, FABRIC_INSTANCE_SEED_DIRS=str(self.r.media))
        e.update(env or {})
        return subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), *args],
                              capture_output=True, text=True, env=e, timeout=120, input=stdin)

    def test_generalise_forgets_the_recorded_person(self):
        from fabric_instance.core import write_json
        self.r.paths.state.mkdir(parents=True, exist_ok=True)
        write_json(self.r.paths.state / "instance-user.json", {"user": "alice"})
        self.assertEqual(self.cli("generalise").returncode, 0)
        self.assertFalse((self.r.paths.state / "instance-user.json").exists())

    def test_status_asks_for_no_code_the_door_may_not_hold_and_none_on_a_cloud_vm(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door))
            door.drop_reply.add("request")
            fb(self.r).run()
            self.assertNotIn("enter it", self.cli("status").stdout)
        r2 = Root()
        try:
            with FakeDoor() as door:
                r2.put_seed(seed_for(door, "cloud", secret=new_secret()))
                fb(r2).run()
                out = subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(r2.root), "status"],
                                     capture_output=True, text=True, timeout=60).stdout
                self.assertIn("confirm the machine on its order", out)
                self.assertNotIn("enter it", out)
        finally:
            r2.close()

    def test_reset_waits_for_a_running_first_boot(self):
        import fcntl
        self.r.paths.state.mkdir(parents=True, exist_ok=True)
        with open(self.r.paths.state / "firstboot.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            p = self.cli("reset")
        self.assertEqual(p.returncode, 75)
        self.assertIn("running", p.stderr)

    def test_root_without_sudo_records_no_person(self):
        with FakeDoor() as door:
            seed_file = self.r.root / "seed.json"
            seed_file.write_text(json.dumps(seed_for(door)))
            env = {k: v for k, v in os.environ.items() if k not in ("SUDO_USER", "FABRIC_INSTANCE_USER")}
            env["FABRIC_INSTANCE_SEED_DIRS"] = str(self.r.media)
            subprocess.run([str(LAYER / "bin/fabric-instance"), "--root", str(self.r.root), "pair", "--seed",
                            str(seed_file), "--max-wait", "0"], capture_output=True, text=True, env=env, timeout=120)
            self.assertFalse((self.r.paths.state / "instance-user.json").exists())

    def test_a_volume_made_again_keeps_one_crypttab_line(self):
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret(), dataVolume={"device": "/dev/vdb"}))
            (self.r.root / "dev").mkdir(exist_ok=True)
            (self.r.root / "dev/tpmrm0").write_text("")
            (self.r.root / "etc").mkdir(exist_ok=True)
            (self.r.root / "etc/crypttab").write_text("other /dev/sda2 none luks\nfabric-data UUID=old none luks\n")
            from fabric_instance.core import write_json
            self.r.paths.state.mkdir(parents=True, exist_ok=True)
            write_json(self.r.paths.state / "data-volume.json", {"state": "formatting", "target": "/dev/vdb"})

            class R(FailRunner):
                def output(self, argv):
                    if argv[:1] == ["blkid"]:
                        return "0b6f6c1e-3a52-4d6e-9d0a-2a6d1d4c9e11\n"
                    return DryRunner.output(self, argv)
            fb(self.r, runner=R(present={"cryptsetup", "systemd-cryptenroll", "mkfs.btrfs"}, rc={"blkid": 0})).run()
            tab = (self.r.root / "etc/crypttab").read_text().splitlines()
            self.assertEqual([l for l in tab if l.startswith("fabric-data")],
                             ["fabric-data UUID=0b6f6c1e-3a52-4d6e-9d0a-2a6d1d4c9e11 none luks,tpm2-device=auto,nofail"])
            self.assertIn("other /dev/sda2 none luks", tab)

    def test_a_file_error_in_a_step_is_a_named_failure(self):
        from fabric_instance import firstboot as fbm

        class Broken(fbm.Firstboot):
            def step_hostname(self):
                raise PermissionError("no")
        with FakeDoor() as door:
            self.r.put_seed(seed_for(door, "cloud", secret=new_secret()))
            out = Broken(self.r.paths, runner=DryRunner(), sleep=lambda s: None, max_wait_s=0).run()
            self.assertEqual((out["at_step"], out["code"]), ("hostname", "os_error:PermissionError"))

