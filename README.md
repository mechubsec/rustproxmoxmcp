<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustproxmoxmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustproxmoxmcp/releases"><img alt="rustproxmoxmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustproxmoxmcp?label=rustproxmoxmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustproxmoxmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustproxmoxmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

One MCP server for many Proxmox VE clusters. It lets an AI agent read guests, nodes, storage, firewall and HA settings, and make changes within each token's scopes, with protected guests and two-person approval for destructive work. Other servers are in the mechub [server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

## How to install

### Manual

You need a Debian 13 amd64 host or LXC (an unprivileged LXC needs `nesting=1`), root, `curl`, [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/), and a Proxmox API token for a [dedicated non-root user](docs/reference.md#the-proxmox-side-token-least-privilege-not-rootpam).

```bash
tarball=rust-proxmoxmcp_1.2.1_amd64.tar.gz
for f in $tarball $tarball.sha256 $tarball.cosign.bundle; do
  curl -fsSLO https://github.com/mechubsec/rustproxmoxmcp/releases/download/v1.2.1/$f
done
sha256sum -c $tarball.sha256
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustproxmoxmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref refs/tags/v1.2.1 \
  --bundle $tarball.cosign.bundle $tarball
```

Continue only if both checks pass, then install as root:

```bash
tar xzf $tarball && cd rust-proxmoxmcp_1.2.1_amd64
./packaging/lxc/install.sh
install -m 0600 -o proxmoxmcp -g proxmoxmcp /dev/null /etc/proxmoxmcp/secrets/pve3.token
```

Put the Proxmox token secret in that file. Edit `/etc/proxmoxmcp/clusters.json`: set `endpoint`, `token_id` and your own `protected_vmids`, and for a private CA add `ca_pem_path`. The shipped unit allows only loopback, link-local and private addresses, but systemd can't enforce that in an unprivileged LXC. The installer's `egress filter` line tells you which you have; see [egress filtering](docs/reference.md#egress-filtering). Then mint a read-only token (it is printed once) and start the service:

```bash
runuser -u proxmoxmcp -- rust-proxmoxmcp token add --tokens-file /var/lib/proxmoxmcp/tokens.json \
  --name my-client --devices '*' --tools '*' --guests '*' --actions read
systemctl enable --now rust-proxmoxmcp
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30031/mcp \
  -H 'content-type: application/json' -d '{}'   # 401 means it is up and asking for a token
```

For Docker, see the [Docker how-to](docs/HOW-TO-SETUP-DOCKER.md).

### With an AI agent

Paste this into your AI coding agent:

```text
Install rust-proxmoxmcp 1.2.1 from https://github.com/mechubsec/rustproxmoxmcp
on a Debian 13 amd64 host or LXC that I name, following the Manual steps in its
README: download the v1.2.1 tarball, its .sha256 and .cosign.bundle, run sha256sum -c and
cosign verify-blob, run packaging/lxc/install.sh, create the token secret file,
edit /etc/proxmoxmcp/clusters.json, mint a token with --actions read, then
systemctl enable --now rust-proxmoxmcp. Check that an unauthenticated POST to
http://127.0.0.1:30031/mcp returns 401.
Ask me which host to use, which Proxmox VE clusters to add and which guests to
protect. Ask before installing anything. Never ask me to paste a password,
token or key: I write the secret files myself, and you send the new token's
output to a 0600 file without reading it. Never turn off TLS or host key
checks, and never pass --lab-mode. Show me every command, and wait for my
approval before you start the service, connect to a cluster or change anything.
```

## How to use

Point your MCP client at the server, keeping the token in an environment variable. For Claude Code, in `.mcp.json`:

```json
{
  "mcpServers": {
    "proxmox": {
      "type": "http",
      "url": "http://127.0.0.1:30031/mcp",
      "headers": { "Authorization": "Bearer ${PROXMOXMCP_TOKEN}" }
    }
  }
}
```

Tools take a `cluster` name from `clusters.json`; guest tools also take a `vmid`. Start with `get_cluster_status`, `get_nodes` and `get_vms`. Destroy, restore, rollback, firewall and HA changes are planned, approved by a second person, then applied.

| Flag | What it does |
|---|---|
| `--transport` | `stdio` (default, read-only) or `streamable-http` |
| `--clusters-file <path>` | Cluster inventory |
| `--state-file <path>` | Keep change sets across restarts |
| `--allow-direct-commit` | Allow tools such as `stop_vm` and `create_vm`, which act at once; refused otherwise |
| `--lab-mode` | Turn off two-person approval. Not for production |

The [reference](docs/reference.md) covers the tools, permissions, configuration, audit and hardening.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Proxmox Server Solutions. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
