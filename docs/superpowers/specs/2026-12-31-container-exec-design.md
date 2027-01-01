# Read-only container exec — design proposal

**Date:** 2026-12-31
**Status:** accepted (not building; the owner decided)
**Issue:** [#216](https://github.com/mechubsec/rustproxmoxmcp/issues/216), split from #210 part 2

## Recommendation

**Do not build it.** Give this server no node SSH credential, and close #216 as
not planned.

The one motivating case is editing another MCP server's inventory. Adding a
device is already that server's own tool (`rustjunosmcp` has `add_device`), and
the remaining gaps (changing or removing an entry) belong there, where the
server can validate its own file. The price of covering them from here is that a
network service gains a route to root on every hypervisor.

## The constraint, checked

The issue says the Proxmox REST API has no LXC exec endpoint. That holds. Checked
against the published API schema
([`apidoc.js`](https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js), PVE 9.x
documentation) on 2026-12-31:

- Nothing under `/nodes/{node}/lxc/{vmid}` runs a command, or reads or writes a
  file in a running container. `pct exec`, `pct pull` and `pct push` are
  node-local CLI commands only.
- `/nodes/{node}/execute` is a root-only batch of API calls, not a shell.
- LXC `termproxy` exists and needs `VM.Console`. It is an interactive terminal
  stream.
- QEMU guests have `agent/exec`, `agent/file-read` and `agent/file-write`.

Two qualifications the issue does not mention:

1. **A read path without SSH does exist, for backups.**
   `/nodes/{node}/storage/{storage}/file-restore/list` and `.../download` extract
   files from a Proxmox Backup Server backup. The data is as old as the backup.
2. **A console can be scripted.** Driving `termproxy` means screen-scraping a
   terminal, needs a guest login unless the container's `cmode` is `shell`, and
   grants an interactive shell rather than a read. Rejected. Whether it accepts
   an API token was not checked.

## Build or not

| | Build it (node SSH) | Do not build |
|---|---|---|
| Server credential | API token with a scoped role, plus a key on every node | API token only |
| Worst case if the server is compromised | Bounded by the Proxmox role *only if* the node-side restriction holds; otherwise root on the cluster | Bounded by the Proxmox role |
| New code | SSH client, node-side wrapper, per-node key install, host key pinning, new grant rules, tests | none |
| Operator cost | Install and update a root-run script on every node | none |
| What is gained | Reading a few allowlisted files in running containers | Operators keep using root SSH, or the owning server's tools |

## Security consequences of node SSH

- `pct exec` is root-only. Whatever the server connects as, the far end runs as
  root on a hypervisor.
- A node shell is outside every control this server has: token scopes, guest
  grants, tiers, protection, change sets and the audit trail. It is also outside
  the Proxmox role, which today is the second boundary when the server itself is
  wrong ([reference](../../reference.md#the-proxmox-side-token-least-privilege-not-rootpam)).
- `AuthorizedGuest` cannot help. It makes a handler that skips authorization fail
  to compile; it says nothing about what a stolen key does without the handler.
- A key restriction moves the whole boundary into one script on the node. A bug
  in its argument parsing is root on the hypervisor.
- One compromised server process reaches every node of every configured cluster.
- Container root controls what comes back: the file, any symlink at the
  allowlisted path, and the `cat` that `pct exec` would run. Output is untrusted
  text delivered to a model.
- In a privileged container, root inside is close to root on the node.
- The runtime image has no shell or utilities and production code spawns no
  process. This adds an SSH client dependency and outbound port 22 to the nodes.
  The egress filter is not enforced in an unprivileged LXC.

## The issue's questions

Each is answered for the recommendation first. The second part applies only if
the owner decides to build anyway.

### Credential

**Nothing.** If built: one dedicated key per node, never an operator's key, with
the node's host key pinned. The login is an unprivileged user whose
`authorized_keys` entry has `restrict,from=...,command=...`, and whose only
`sudo` rule is one root-owned wrapper. The wrapper accepts
`read <vmid> <path-id>` and nothing else, and holds the path allowlist and the
protection check itself. A check made only in the server protects nothing when
the server is what was compromised.

### Surface

**None.** If built: one verb, `read`. The caller names a guest and a path ID that
the node maps to a fixed path. No argv, path, glob or directory listing from the
caller. Cap the size and time. Run no shell in the guest.

It must not be an ordinary read tool. A read-tier tool is reachable by
`tools: ["*"]` and by the tokenless stdio grant, which sees every guest. It
belongs in `WRITE_TOOLS` (excluded from the wildcard, unavailable over stdio),
named explicitly on a token, even though it changes nothing. Redaction is
best-effort and must not be the reason a path is considered safe.

### Writes

**None, and not in a later phase either.** A write into a container running
another control service edits that service's controls: its inventory, tokens or
policy. The design already keeps `add_cluster` and `grant_waiver` out of the
tool surface for that reason.

If built regardless, it is change-set only, as the issue says, and needs more
than the issue says: the fingerprint is the file's prior digest, the node
wrapper must compare and replace atomically, and the preview the approver reads
would store file contents, possibly secrets, in change-set state.

### Protected containers

**Refuse outright, reads included.** This is stricter than today, where read
tools see protected guests, because file contents are a different kind of data
from configuration and status. No waiver, no `--protectedtag`, no lab-mode
override, and the wrapper checks the tag on the node. Unknown guest or failed
resolution refuses, as now. A server-side pin (`protected_vmids`) is not visible
to the node, so the wrapper needs its own copy of that list.

The same rule should apply to any backup file-restore tool.

### Does another server's own tool make this unnecessary?

**Mostly, yes.** `add_device` validates the entry and persists it atomically,
which a file edit from outside would not. It does not cover removing or editing
an entry; if that hurts, file it on the server that owns the file. This proposal
did not survey every other server's tools.

## If a read need appears later

Reopen with the concrete file and guest type. In order of preference:

1. A tool on the service that owns the file.
2. A VM: `agent/file-read` with `VM.GuestAgent.FileRead`, on an allowlist. Small,
   and needs no new credential. It does not help containers.
3. A container, where stale data is acceptable: PBS file-restore. No SSH. Not
   verified against a live cluster is whether the documented role can already
   read backup contents; Proxmox gates these endpoints on read access to the
   volume. Check that first, whether or not a tool is ever built.
4. A container, live: a forced-command SSH login *inside that one container*,
   opted in by its owner. The blast radius is one guest rather than the cluster.

Node SSH is not on the list.
