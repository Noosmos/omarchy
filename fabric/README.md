# Fabric instance layer for Omarchy

This folder turns an Omarchy machine into a Fabric instance: on first boot it reads a small seed, makes the machine's
own key, installs the coding agents the seed names as the packages Omarchy's installer names for them, pairs the machine to its Fabric
account through the account door, and then reports its health on a timer. The same layer serves two cases:

- **Cloud instance.** A VM made from an Omarchy image we build. The platform that ordered the VM hands it the seed with
  the order's one-time provisioning secret, so the VM pairs to that order with nobody at its keyboard: the person who
  ordered it confirms once on the website and the VM comes up as a working instance.
- **Local instance.** Someone already running Omarchy installs the layer (`install/fabric-layer.sh`) and runs
  `fabric-instance pair --seed <file>`; they type the code on the website, compare the device fingerprint, accept the
  binding at the machine, and the machine joins their account.

Every Fabric file lives under `fabric/`, so upstream Omarchy merges into this fork never touch it.

## What it uses from Omarchy

| Omarchy piece | Used for |
| --- | --- |
| `omarchy-install-ai-cli` (every coding agent as a package on the fast ring) | installs the agents the seed names (`claude`, `codex`, `opencode` and the rest) and keeps them current through `omarchy update` |
| `omarchy agent account` (several subscriptions per agent, switch threshold, SSH transfer) | where an instance's subscription accounts live once the account door hands them over |
| `omarchy agent resume`, `omarchy agent computer`, `omarchy agent browser` | agents that survive a reboot and work on a hidden desktop of their own on the VM |
| `omarchy models` | local open models for cheap volume work on machines that can run them |
| `omarchy-agent-usage-*` | per-provider usage records the health beacon can carry later |
| unattended install from a `cidata` drive (manual chapter 06), btrfs snapshots, `omarchy update` | the image build, rollback before every update, and the OS update path |

## Pieces

| Path | What it is |
| --- | --- |
| `lib/fabric_instance/` | the layer (Python standard library only): seed checks, the device keys (Ed25519 per RFC 8032 and X25519 per RFC 7748, pure Python), the pairing client, the signed beacon, the resumable first boot (identity, seed, an early pairing request for a cloud VM, encrypted data volume, hostname (a cloud VM takes the seed's; a person's machine keeps its own), SSH, agents installed by Omarchy and set up as the instance user, pairing, beacon) |
| `bin/fabric-instance` | the command: `seed-check`, `pair`, `consent`, `firstboot`, `beacon`, `status`, `reset` (forget an unfinished pairing on a person's machine), `generalise` (build VMs only) |
| `system/` | `fabric-instance-cidata.service` (mounts a seed drive read-only), `fabric-instance-firstboot.service`, `fabric-instance-beacon.service` and `.timer` |
| `install/fabric-layer.sh` | installs the layer into `/` or an image build's target root; idempotent |
| `build/make-seed-drive.sh` | writes a `cidata` seed drive for one machine |
| `build/build-cloud-image.sh` | the cloud image build: checks the host, then installs Omarchy unattended in a VM, adds the layer, generalises and captures the disk |
| `schemas/fabric-node-seed-instance.schema.json` | the JSON Schema of the seed's instance role |
| `tests/` | `python3 -m unittest discover -s fabric/tests -p 'test_*.py'` with a loopback account door |

## The seed

The seed is the account door's `fabric-node-seed/2` with `role: instance` (the `node` role is a different layer that
joins an existing estate; this one creates an instance). It reaches the machine in one of three ways: as
`/etc/fabric-instance/seed.json` (cloud-init `write_files`, 0600), as `fabric-node-seed.json` on a `cidata` drive
(`build/make-seed-drive.sh`), or as the VM's user data on the provider's link-local metadata service (the URLs the
image lists in `/usr/share/fabric-instance/metadata-urls`).

```json
{
  "schema": "fabric-node-seed/2",
  "role": "instance",
  "mode": "cloud",
  "pairing": {
    "platformUrl": "https://door.example",
    "doorPublicKey": "<the door's Ed25519 public key, base64url>",
    "cloudId": "<the order's cloud id, uuid or ULID>",
    "provisioningSecret": "<one-time, cloud only>",
    "claimDeadline": "2026-12-17T03:00:00Z"
  },
  "hostname": "studio-vm-1",
  "agents": ["claude", "codex"],
  "defaultAgent": "claude",
  "ssh": {"authorizedKeys": ["ssh-ed25519 AAAA... person@laptop"]},
  "dataVolume": {"sizeGb": 8}
}
```

`dataVolume` (optional; a cloud VM always gets one, a local machine only when asked) names a block `device` or a
`sizeGb` for a file-backed volume. First boot makes it LUKS2 with a key generated on the machine, enrolls that key
into the TPM2 so the volume opens at an unattended reboot, and destroys the key file. A VM without a TPM2 still pairs
and beats, with the volume deferred and the beacon check `disk-encrypted` failing, so no customer content goes on it.

The image holds no secret. A cloud seed holds one, the order's provisioning secret: it travels only in the
`Authorization: Provision` header of the pairing request (never in a body), the door keeps only its SHA-256 and drops
it at the claim, and the machine deletes its own copies (`/etc/fabric-instance/seed.json` and the copy in its state
folder) as soon as it is paired. A copy the machine cannot delete may remain where the provider put it (a read-only
`cidata` drive, the metadata service's user data); it is worthless after the claim, because the secret is single use.
The door key is pinned by the seed: a grant signed by any other key is refused, and no door call follows a redirect.

A local machine binds only when the person at it accepts: at the `pair` prompt, or, while the first-boot unit waits,
with `sudo fabric-instance consent` once the machine names the account the code was entered for. The code and,
later, the account (owner id, subject, estate, role) are shown by `sudo fabric-instance status`, in
`/run/fabric-instance/pairing.txt` (root only) and on text consoles (`/etc/issue.d`, redrawn with `agetty --reload`;
Omarchy's graphical greeter does not read it), and `fabric-instance pair` prints them in its terminal as soon as they
are known, also when it resumes a waiting request. Both files are root-only, so another local user or an agent cannot
read the code and race the person to the website. With no answer at `pair`'s prompt (closed input) nothing is
refused: the person accepts with `sudo fabric-instance consent --account <id>` and runs `pair` again (or the
first-boot unit, where it is enabled, finishes by itself).

A person's own machine changes nothing for the seed before they consent: its data volume, SSH keys, sshd and the
agents come after the pairing (on a cloud VM before it, so the order's VM is ready when it is confirmed), the instance
user is the person who ran `sudo fabric-instance pair` (recorded, so the first-boot unit uses it too), and the machine
keeps its own hostname. `reset` never touches a cloud VM waiting for its order (its key is pinned by the order). A cloud seed, which binds with nobody asked, is taken only by a
VM made from the Fabric image (`generalise` leaves the mark first boot records); a person's machine refuses one from a
drive or a metadata answer. `consent` shows the account and asks
on a terminal; without one it needs `--account` with the id the machine names. That consent holds for that one grant: it goes with its request when the request ends, so it never accepts a later code or an
account the person did not see. The unit never refuses for them.

Agents: for each agent the seed names, first boot asks `omarchy-install-ai-cli --package` for the package and installs
the packages in one `pacman -S --needed` transaction, as Omarchy's own `omarchy-pkg-add` does; the system upgrade stays
with `omarchy update`. An agent that Omarchy installs through a script of its own (for example
`omarchy-install-ai-cli-agy`) is not run through that script yet; installed and failed agents are recorded and the
beacon's `agents-installed` check names a failure.

SSH: only when the seed brings keys. First boot writes `/etc/ssh/sshd_config.d/05-fabric-instance.conf` (keys only,
no root login), reads the effective settings back with `sshd -T`, and leaves sshd closed if they do not say so.

A pairing survives lost answers: the request is recorded before it is sent (a lost answer is resumed by polling the
same request), the grant and the ack are recorded before the ack (a lost ack answer is repeated, and the door answers
a repeated ack with its first result; an ack the door itself refuses is never repeated, the machine asks again), the
code is shown again whenever the door is known to hold the request (after a lost answer or a reboot), and a local
pairing that ends without an instance asks again with new device keys, because the door uses a device key for one
pairing only. A cloud VM keeps its key: the cloud pinned it.

## The handshake

| Step | Machine | Door |
| --- | --- | --- |
| 1 | makes an Ed25519 device key and an X25519 key (0600) and sends `pairing-request/1`, self-signed, with a fresh ULID and a 32-byte nonce | checks the self-signature, the clock (300 s), that the key and nonce are new and the key was never used for another pairing; a cloud request also checks the Provision secret against its order |
| 2 | derives the code: 40 bits of SHA-256(`fabric-pair-code/1`, 0x00, key, nonce) in Crockford base32, `XXXX-XXXX`; shows it with the key fingerprint (`pair`'s terminal, `sudo fabric-instance status`, `/run/fabric-instance/pairing.txt`, text consoles) | derives the same code, so a relay that swaps the key changes the code |
| 3 | polls with `fabric-call/1` signed headers at the door's pace | the person confirms: types the code (local) or presses confirm on the order (cloud) |
| 4 | gets `pairing-grant/1`; checks the pinned door signature, the request, key, key id and nonce echoes, `oneTime`, a lifetime of at most 900 s (local) or 24 hours (cloud), no sealed items yet, the mode | |
| 5 | local mode: asks the person at the machine to accept the binding (`fabric-instance pair`, or `fabric-instance consent` after the machine names the account); with no answer yet it waits; acknowledges once | marks the grant consumed; a second read answers 410 |
| 6 | sends `instance-beacon/1` (counts and slugs only) on the grant's cadence; follows the cadence; records the desired state (acting on pause, read-only and delete on the machine is not built yet) | answers the desired state and cadence |

## Run the tests

```sh
python3 -B -m unittest discover -s fabric/tests -p 'test_*.py'
```

They need no root, no network and no Omarchy: every test runs under a temporary root against a loopback door.
