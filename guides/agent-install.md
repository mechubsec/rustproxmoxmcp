# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rust-proxmoxmcp from
https://github.com/mechubsec/rustproxmoxmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against clusters and guests the user names. Never run destroy,
  restore, rollback or `--lab-mode` against production.
- Never use a `root@pam` API token for the server.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustproxmoxmcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `rust-proxmoxmcp_<version>_amd64.tar.gz` plus `.sha256` and `.cosign.bundle` (unpacks to `rust-proxmoxmcp_<version>_amd64/`) |
| Image | `ghcr.io/mechubsec/rustproxmoxmcp:<version>` (also `docker.io/mechub/rustproxmoxmcp`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30031/mcp` (HTTP, with the drop-in below) or stdio |
| LXC layout | user `proxmoxmcp`; config `/etc/proxmoxmcp/` (`clusters.json`, `secrets/<cluster>.token`, `audit-hmac.key`); state `/var/lib/proxmoxmcp/` (`tokens.json`, `changeset-state.json`, `audit.jsonl`); unit `rust-proxmoxmcp.service` |
| Platform | Debian 13 only for the LXC package: `install.sh` refuses anything else and the binary needs GLIBC 2.38 |
| Proxmox credentials | One API token per cluster (`token_id` plus a secret in `token_secret_file`, or `token_secret_env`), never `root@pam` |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustproxmoxmcp --json tagName --jq .tagName)
# without gh (the latest published release, not just the highest tag):
# tag=$(curl -fsSL https://api.github.com/repos/mechubsec/rustproxmoxmcp/releases/latest \
#   | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir proxmoxmcp-install && cd proxmoxmcp-install
base="https://github.com/mechubsec/rustproxmoxmcp/releases/download/$tag"
tarball="rust-proxmoxmcp_${version}_amd64.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustproxmoxmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker, pull that version, resolve its digest, verify the digest and run it
by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustproxmoxmcp
docker pull "$repo:$version"
image=$(docker image inspect "$repo:$version" --format '{{index .RepoDigests 0}}')
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustproxmoxmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected (verify
  against what you read; report any difference):
  - it must run as root on Debian 13, from inside the unpacked directory;
  - system user and group `proxmoxmcp` (shell `/usr/sbin/nologin`, home
    `/var/lib/proxmoxmcp`), through `systemd-sysusers`, and the directories
    from `packaging/systemd/rust-proxmoxmcp.tmpfiles`;
  - `/usr/local/bin/rust-proxmoxmcp`, `/etc/systemd/system/rust-proxmoxmcp.service`,
    `/etc/proxmoxmcp/` (mode 0750, root-owned, with `secrets/` at 0700), an
    example `clusters.json` copied in only if absent, an empty
    `/var/lib/proxmoxmcp/tokens.json` (0600) and a generated
    `/etc/proxmoxmcp/audit-hmac.key` (0600, never regenerated);
  - `apt-get install` of `ca-certificates`;
  - a probe of whether systemd's egress filter is enforced, reported as
    informational;
  - no listening port of its own, and it does not start the service.
  - It makes no network calls other than `apt-get`.
- `packaging/systemd/rust-proxmoxmcp.service`: the hardening flags, the egress
  allow-list (loopback, link-local and RFC 1918 only), and that it does not
  pass `--lab-mode`. **Its `ExecStart` is a template**: it expects TLS files
  under `/etc/proxmoxmcp/tls/` and the host name `proxmoxmcp.example.org`, so
  the service will not start until a drop-in replaces it (step 6). Report that.
- The README sections "Change control", "Authorization model" and "The
  Proxmox-side token: least privilege, not `root@pam`". Summarize them.
- The token scope you intend to mint (see step 4).

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no token, no listening port, runs as the user.
     Stdio carries no caller context, so token scopes do not apply to it; the
     launcher can use every cluster in the inventory.
   - *HTTP service in Docker* (`--transport streamable-http`).
   - *HTTP service in a Debian 13 LXC* (the package).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
   The unit's egress allow-list only reaches private address ranges; a cluster
   on a public address needs the unit's `IPAddressAllow` widened, which you
   must show the user rather than do silently.
3. **Which Proxmox VE clusters to add**: the name, `endpoint`
   (`https://host:8006`), and CA (`ca_pem_path` for a private CA; there is no
   insecure-skip-verify). The user writes `clusters.json` and each cluster's
   token-secret file themselves. Prefer `token_secret_file` to
   `token_secret_env`.
4. **The Proxmox-side API token.** Create a dedicated non-root user and the
   least-privilege `ProxmoxMcp` role from the README section "The Proxmox-side
   token: least privilege, not `root@pam`". Never `root@pam`. The user runs the
   `pveum` commands and keeps the printed secret; you never see it. For a
   read-only deployment the audit privileges (`VM.Audit`, `Sys.Audit`,
   `Datastore.Audit`) are enough; grant the others only for the write tools the
   user wants.
5. **Protection.** Which VMIDs and tags to protect (`protected_vmids`,
   `protected_tags`, default tag `protected`), including the guest that runs
   this agent and the server itself. Do not keep the example file's VMID list.
6. **Access.** Start with a read-only token: `--tools '*' --guests '*'
   --actions read`. The tool wildcard never reaches a mutating tool; name write
   tools explicitly only if the user asks. A token that will approve change
   sets needs `--actor-type human` and should belong to a different person
   than the planner.

Safety defaults you must keep and state to the user:

- Destructive work goes through `plan_proxmox_destroy`, then approve, then
  apply; a second principal approves.
- **`--lab-mode` overrides protection as well as approval.** On a lab-mode
  server a *protected* guest is approved on creation with no second principal.
  Never pass it, and never against production clusters.
- There is no waiver tool and no `force` argument; `--waivers-file` is an
  operator-owned file. Do not create one as part of the install.
- Never plan, approve or apply anything as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<pve-token-secret>`), and wait for the user's approval. Then check
the modes of the files the user wrote (`stat -c '%a %n'`); `clusters.json`, each
token-secret file and `tokens.json` must be `600`.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user, unit and directories and leaves the service stopped:

```sh
dir="rust-proxmoxmcp_${version}_amd64"
pct push <vmid> "$tarball" /tmp/pkg.tar.gz
pct exec <vmid> -- bash -lc "cd /tmp && tar xzf pkg.tar.gz && cd $dir && ./packaging/lxc/install.sh"
```

Place the user's `clusters.json`, `secrets/<cluster>.token` files, then set
ownership and modes: `chown -R proxmoxmcp:proxmoxmcp /etc/proxmoxmcp
/var/lib/proxmoxmcp`, files `0600`, `secrets/` `0700`. Follow
[`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md) sections 5 and 6.

Then replace the template `ExecStart` with a drop-in at
`/etc/systemd/system/rust-proxmoxmcp.service.d/override.conf` (create the
directory first; do not edit the shipped unit). No `--lab-mode`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/rust-proxmoxmcp \
    --clusters-file /etc/proxmoxmcp/clusters.json \
    --tokens-file /var/lib/proxmoxmcp/tokens.json \
    --state-file /var/lib/proxmoxmcp/changeset-state.json \
    --transport streamable-http \
    --host 127.0.0.1 \
    --port 30031 \
    --allowed-host 127.0.0.1:30031 \
    --allowed-origin http://127.0.0.1:30031 \
    --audit-format json \
    --audit-log-file /var/lib/proxmoxmcp/audit.jsonl \
    --audit-journald \
    --audit-redact devices=hmac \
    --audit-hmac-key-file /etc/proxmoxmcp/audit-hmac.key
```

**Docker.** Use the user's `clusters.json`, `secrets/`, `tokens.json` and a
state directory exactly as in
[`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md), owned by
UID/GID `65532` (or run with `--user`), files mode `0600` and directories
(`secrets/`, state) mode `0700`, with `$image` from step 2 (by digest). The
image ENTRYPOINT already supplies `--clusters-file`, `--tokens-file` and
`--audit-hmac-key-file`; do not repeat them. Use the two-person `docker run`
from that guide, with no `--lab-mode`. The state directory must persist: it
holds change-set state and the audit key. That command publishes the server on
host port `30033`, so the client URL below uses `30033`, not `30031`.

**Stdio.** Copy `rust-proxmoxmcp` from the verified tarball to a user-owned
path with mode 0755. The tarball binary is Linux x86_64 and needs a recent glibc: check `uname -sm` and `ldd --version` first, and if the host is macOS, Windows, ARM or an older Linux, do not offer this path; use Docker (stdio in a container) or a source build the user approves instead. Check the flags with `rust-proxmoxmcp --help` before
registering. The client launches it as
`rust-proxmoxmcp --transport stdio --clusters-file <abs path> --state-file <abs path>`.
Any `token_secret_env` variable must be in the client's environment; do not
write its value into the MCP config.

**Mint the read-only token (HTTP).** Redirect stdout to a `0600` file
(`umask 077`) so the secret never enters your context, do not read that file,
and tell the user its path. The user copies the secret into their client's
secret store or an environment variable. LXC, as the service user so the token
store stays readable by the service:

```sh
pct exec <vmid> -- bash -lc "umask 077; runuser -u proxmoxmcp -- rust-proxmoxmcp token add \
  --tokens-file /var/lib/proxmoxmcp/tokens.json --name my-client \
  --devices '*' --tools '*' --guests '*' --actions read > /root/my-client.token"
```

On Docker, run the same `token add` against the host `tokens.json` that the
`docker run` mounts (`$PWD/tokens.json` in the Docker guide), not a copy inside
the state directory, and redirect to a `0600` file. `token add` replaces that file atomically and a
single-file bind mount keeps the old inode, so on Docker recreate the container
after minting (`docker rm -f`, then the same `docker run`); `SIGHUP` will not
see the new token. On LXC, start or reload the server; the token store is
re-read on `SIGHUP`:

```sh
pct exec <vmid> -- systemctl daemon-reload
pct exec <vmid> -- systemctl enable --now rust-proxmoxmcp            # LXC, first start
pct exec <vmid> -- systemctl kill -s HUP rust-proxmoxmcp.service   # LXC, if running
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `PROXMOXMCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30031/mcp"` (Docker: the published
  port, `30033` with the Docker guide's command) and
  `"headers": {"Authorization": "Bearer ${PROXMOXMCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.proxmox]`, with
  `url = "http://127.0.0.1:30031/mcp"` (Docker: the published port) and
  `bearer_token_env_var = "PROXMOXMCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: a `command` of the binary path with the arguments above.

Restart or reload the client. The server is on a loopback address; for remote
clients use `--tls-cert`/`--tls-key` with matching `--allowed-host` and
`--allowed-origin`, or an SSH tunnel, never `--allow-no-auth`.

## 7. Verify and report

- Call `get_cluster_status`, then one more read-only tool such as `get_nodes`,
  against **one** cluster the user named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30031/mcp -H 'content-type: application/json' -d '{}'` on the
  Docker host (use the published port, `30033`), or inside the guest for LXC
  (`pct exec <vmid> -- curl ...`). It should print `401` (up, rejecting
  unauthenticated callers). `000` means nothing is listening and `421` means
  the allowed-host list is wrong.
- Re-check that `clusters.json`, each token-secret file and `tokens.json` are
  mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rust-proxmoxmcp token list --tokens-file ...` shows
  names and scopes, never secrets), the protected VMIDs and tags, the safety
  mode, and how to uninstall: stop and disable `rust-proxmoxmcp`, remove
  `/usr/local/bin/rust-proxmoxmcp`, the unit and any drop-in,
  `/etc/proxmoxmcp` and `/var/lib/proxmoxmcp`, and the `proxmoxmcp` user (LXC);
  remove the container and its state directory (Docker); or delete the client
  config entry and the binary (stdio). Tell the user the Proxmox API token and
  role they created are theirs to revoke.

Never use production clusters, real customer guests or real credentials to test
the install.
