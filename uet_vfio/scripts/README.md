# Scripts

Most of these run on the bare-metal host that carries the device models and
the QEMU guests (`idaho`), not on the workstation and not in a guest. They
live here so they are versioned and so a rebuilt host can be brought back
from the repository rather than from memory; the host runs them from
`~/.bin`.

    install -m755 uet_vfio/scripts/uet-* ~/.bin/

**Edit them here, not in `~/.bin`.** The installed copy is a copy. Editing
it works right up until the commit, which then ships a script that is not
the one that ran the tests.

The two without the `uet-` prefix are workstation scripts, run from the
repository root, and the install line above deliberately skips them.

| Script | What it does |
|---|---|
| `uet-netns-up [--device]` | the `uet0`/`uet1` namespaces and the veth pair between them. `--device` leaves the veths unnumbered, which is what the two-guest topology wants: the guest owns the network identity. |
| `uet-netns-down` | tears them down |
| `uet-dev-run` | starts one device model on a guaranteed-fresh socket, refusing to remove one another process is still listening on |
| `uet-pair-up` | the whole two-guest topology from scratch: namespaces, neighbours, both device models, both QEMUs, both drivers. The only sanctioned way to pick up a rebuilt device model. |
| `uet-guest-refresh [--clean] [0\|1\|both]` | mirrors current source into the guests with `rsync --delete`, rebuilding the kernel module *and* rdma-core together, then `sync`. Keeps the build directory, so an unchanged tree refreshes in ~10 s against ~120 s from scratch; `--clean` forces the latter. |
| `uet-guest-driver` | reloads `uet_ref` in both guests and addresses the netdev |
| `uet-guest-tests` | the guest battery; exit 0 only if every check passes |
| `uet-check-kmod` | the kernel's own checkpatch over the driver, run here against `$UET_KERNELDIR` (default `~/rdma-next`) |

### Investigating the shared-completion-queue instability

Still open; `PDS_FLAKE_INVESTIGATION.md` has the findings and the
reproduction ordering these depend on.

| Script | What it does |
|---|---|
| `uet-flake-rate <n> [label]` | runs the failing sequence n times and reports a rate; on failure dumps live object counts and both device logs |
| `uet-catch-ack <n>` | stops at the first failure and pulls out every rejected acknowledgement, counted by reason |
| `uet-hang-probe <n>` | runs both sides detached and samples device counters *while the test is still stuck*, which is what separates never-submitted from never-completed from never-delivered |

### Workstation scripts

Run from the repository root. See `PRECOMMIT.md`.

| Script | What it does |
|---|---|
| `check-registers` | verifies `REGISTERS.md` still describes `uet_dev_abi.h`; exit 1 on any disagreement |
| `check-cruft` | scans added lines and new files in both repositories for what a reviewer will ask about first |
| `check-mirror` | verifies rdma-core's copies of the core uapi headers still match the kernel tree they came from; exit 1 on drift, `--fix` to re-sync |

Three things they get right that are easy to get wrong by hand, each of
which cost real time before it was encoded here:

- **Refresh both halves together.** The module and the provider share three
  headers and a device ABI revision. A stale module answering a current
  provider is indistinguishable, from userspace, from a broken device.
- **Shut the guests down, do not kill them.** A build that is only in the
  page cache does not survive `pkill -9`, and the binaries come back
  zero-length after the next boot - which reads as a broken toolchain
  rather than a lost write, and `ninja` will not rebuild them because it
  believes they are current.
- **A test that abandons a transfer needs a peer of its own.** A failed
  transfer leaves the packet delivery context to that peer in error, and
  nothing recovers it - so every later send to that peer fails, from any
  endpoint. `uet-pair-up` installs a permanent neighbour entry for
  10.99.0.3, an address on the segment nothing answers to, and `wiretest`
  aims there. Pointed at the other guest it made every two-guest test after
  it fail for reasons of its own making.
- **`uet-netns-up`/`down` are idempotent.** Up clears the slate before
  building on it; down reports what it could not remove instead of hiding
  the failure. A half-cleaned topology used to stop the next bring-up with
  `RTNETLINK answers: File exists`, which presents as every test failing at
  once and points at the kernel rather than at these scripts.
- **Pin the guest kernel.** Left alone the guests upgrade themselves into a
  kernel whose `linux-modules-extra` is absent, `ib_uverbs` disappears, and
  the module loads against nothing.

`UET_DEV_TRACE=1` in `uet-pair-up`'s environment turns on the device
models' object and completion trace, timestamped. See `VFIO_RUNBOOK.md`.
