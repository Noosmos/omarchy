# Fabric on Omarchy: the image path

How an Omarchy image becomes a ready Fabric instance, from the build to updates. The layer's code is described in
`fabric/README.md`; this page holds the decisions and the security floors.

## Decisions

| # | Decision | Why |
| --- | --- | --- |
| D1 | Every Fabric file lives under `fabric/`; nothing outside it changes | upstream Omarchy merges into this fork stay conflict-free (the fork follows upstream `quattro` by fast-forward) |
| D2 | The image is built with upstream's own tools: the Omarchy ISO's unattended install from a `cidata` drive, driven by `omarchy-iso`'s VM harness (`omarchy-iso-test --keep-running`); the layer goes in over SSH; the disk is generalised and captured | no installer fork to maintain; upstream already tests this path nightly in QEMU |
| D3 | One protocol for both modes: the same pairing handshake and beacon on a VM (`fabric-instance firstboot`) and on a person's machine (`fabric-instance pair`) | one door, one set of tests, one audit |
| D4 | The image holds no secret; a cloud seed holds only the order's one-time provisioning secret, in a header, deleted after pairing | a leaked image or log exposes nothing; a leaked seed opens one order once, until its deadline |
| D5 | Coding agents come from Omarchy (`omarchy-install-ai-cli`), not from our own installers; their accounts from the account door's hand-over into Omarchy's `omarchy agent account` | Omarchy already packages and updates 20+ agent CLIs and keeps several subscriptions per CLI |
| D6 | Pure-Python Ed25519 and X25519 (standard library only) | the layer runs on any Omarchy machine with no compiled dependency; the signatures are few |
| D7 | Updates: Omarchy's own `omarchy update` (snapshot first) for the OS and agents; the layer updates as a package of this fork; a new image only for new machines | installed instances never need a reimage |

## Security floors

| # | Floor | Where it holds | State |
| --- | --- | --- | --- |
| S1 | No secret in the image or in any log; the seed copy, device key and KEM key are 0600 in a 0700 folder | `core.py` (modes), `firstboot.py` (journal has names and states only), tests `test_firstboot_cli_never_prints_the_secret`, `test_cloud_pairs_after_the_order_owner_confirms_and_forgets_the_secret` | built, tested |
| S2 | The root disk of a generic image is not a confidentiality boundary: its LUKS key file is the same in every copy. Boards, the memory cache and agent work live on a per-VM LUKS2 data volume made at first boot, its key made on the VM, enrolled into the TPM2 (PCR 7) and destroyed. A seed never formats a device that holds anything; any setup failure defers the volume; the beacon reports `disk-encrypted` only while the volume is mounted | `firstboot.step_datavolume`, tests `DataVolumeTest`, `CloneAndVolumeTest`, `test_a_seed_never_formats_a_device_that_holds_anything` | built, tested with a fake runner. Open: the device and KEM keys, `grant.json` and `instance.json` are still in `/var/lib/fabric-instance` on the root, so a disk snapshot of a VM can sign as that instance; they move onto the volume (or are sealed to the TPM2) before a real customer VM; a recovery wrap to a key the person holds; a real-VM run with a vTPM. Until then images are for test VMs |
| S3 | The door key is pinned by the seed; every grant echo is checked (request, key, key id, nonce, one-time, lifetime, mode) | `pairing.check_grant`, tests `test_grant_echo_checks`, `test_grant_signed_by_another_key_is_refused` | built, tested |
| S4 | A local machine binds only with the consent of the person at it (and takes no cloud seed: only a VM from the image does, `firstboot._refuse_cloud_seed_on_own_machine`; its data volume, SSH keys and agents come after the pairing, `LOCAL_STEPS`), given for one grant after the machine named its account (owner id, subject, estate, role; shown by `pair`, `status`, the runtime file and text consoles; `consent` asks on a terminal, else needs `--account`); with no answer yet the unit waits and never refuses for them | `pairing.finish(consent=...)` (None = not answered; the offer names the account), `fabric-instance consent` (bound to the offer's grantId, dropped with its request), tests `test_local_without_consent_waits_and_a_refusal_asks_again`, `test_a_consent_never_carries_over_to_another_request` | built, tested |
| S5 | A clone of a generic image never keeps the build VM's identity: `generalise` empties `/etc/machine-id`, removes the SSH host keys and the seed's SSH keys; first boot's `identity` step runs before the seed is read, makes device keys, checks the machine-id against the build's digest and restarts sshd on the new host keys | `cli generalise`, `firstboot.step_identity`, tests `test_generic_image_gets_a_new_identity`, `test_generalise_clears_identity_and_the_seed_keys_and_identity_runs_before_any_seed` | built, tested |
| S6 | The beacon carries counts and slugs only, and refuses to send a credential-shaped value | `beacon.build` | built |
| S7 | SSH is keys only, opened only when the seed brings keys | `firstboot.step_ssh` writes `sshd_config.d/05-fabric-instance.conf` (PasswordAuthentication, KbdInteractiveAuthentication and PermitRootLogin no; AuthenticationMethods publickey), reads it back with `sshd -T` and opens sshd only then (tests `test_ssh_is_keys_only_whatever_the_image_says`, `test_sshd_is_not_opened_when_keys_only_cannot_be_read_back`); the image build disables the harness's sshd and its firewall rule before capture (`build/build-cloud-image.sh` step 5) | built; the build step is not yet run on a KVM host |
| S8 | The image build checks the ISO's SHA-256 and records every input commit and digest | `build/build-cloud-image.sh` | written, not yet run on a KVM host |
| S9 | What the machine sends has the contract's closed shapes: the pairing request's machine block is exactly `machineId` (an HMAC of `/etc/machine-id`, never the raw id), `platform`, `arch`, `model`, `hostname`, `osVersion`; the ack is a signed `pairing-ack/1` | `pairing.machine_facts`, `pairing.finish`, tests `ContractShapeTest`; the door's schemas accept the request, ack and beacon | built, tested |
| S10 | Pairing survives lost answers and refusals without breaking the door's rules (one device key per pairing, a repeated ack answers the first result, a cloud key stays pinned) | `pairing.start`, `pairing.finish`, tests `ResumeAndRetryTest`, `FifthReviewTest` | built, tested |
| S11 | The data volume never blocks pairing and is never reported encrypted unless mounted: any setup failure closes the mapping and defers the volume | `firstboot.step_datavolume`, tests `CloneAndVolumeTest` | built, tested |

## Build hosts

| Host | Can build | Note |
| --- | --- | --- |
| Linux x86_64 with KVM (Arch's `edk2-ovmf`) | the x86_64 image | the only route today; upstream's harness drives `qemu-system-x86_64` with Arch's x64 OVMF paths |
| Linux aarch64 with KVM | not yet | `omarchy-iso` builds aarch64 ISOs, but its test harness boots x86_64 only; `build-cloud-image.sh` refuses `--arch aarch64` until it does |
| Apple silicon Mac | no image build | Apple Virtualization runs aarch64 Linux guests (Tart, Lima), but upstream's harness drives QEMU only. It does run the end-to-end test: the 4.6.1 aarch64 ISO installs unattended from a `cidata` drive, the layer goes in, a generalised clone boots, pairs and beats (no vTPM there, so the data volume is deferred) |
