# Threat model

## What this project does and where untrusted input enters
rust-proxmoxmcp is an MCP server that lets an AI agent or operator read and manage one or more Proxmox VE clusters through the Proxmox API. It authorizes each call against a bearer token and acts on the cluster with a separate, operator-provisioned Proxmox API token. Rust workspace: `rust-proxmoxmcp-core` (cluster client, catalog, guest resolution, grants, protection, fingerprints, previews, waivers) and `rust-proxmoxmcp` (server binary, CLI, HTTP transport, change-set wiring). Shared plumbing (auth store, audit, change-set coordinator, HTTP client, secret loader, redaction) comes from the mecmcp crates at a pinned git tag; treat those as dependencies, but misuse of them from this repo is in scope.

Untrusted input:
- **MCP transport.** Streamable-HTTP (bearer auth, optional TLS, allowed-host and origin checks) and stdio. Anyone who can reach the HTTP port is untrusted until a bearer token validates.
- **Tool arguments** from a token holder, who is only partly trusted: cluster name, VMID, node, storage, snapshot and backup names, firewall selectors, guest configuration values, and `download_iso` URLs. These become Proxmox API paths, query strings and request bodies.
- **Proxmox API responses** (guest names, tags, pools, config values, task output, UPIDs) are parsed back and used for guest resolution, protection decisions, fingerprints and previews. A compromised or malicious guest owner can influence names, tags and descriptions that flow into these.
- **Files on disk:** `clusters.json`, `tokens.json`, `waivers.json`, per-cluster token secret files, CA PEM files, the change-set state directory and the audit log. These are operator-controlled; the loader's permission, ownership and symlink checks are the defense against other local users.
- Operator CLI flags and the environment are trusted.

## Components that matter most / least
Most important:
- **Authentication and token scoping.** Stage 1 (bearer token, tool scope, device scope; a wildcard tool scope must not reach any mutating tool) and Stage 2 (guest resolution and the token's grant: VMID ranges, tags, pools and action tier read/low/destructive). A grant-less token must be refused for guest-addressed tools. Errors must not leak guest details.
- **Protected-guest guard.** A guest is protected if it is in `protected_vmids` or carries a tag in `protected_tags`. A protected guest must be unreachable through any mutating or service-interrupting tool unless an operator waiver or lab mode supplies the override. Look for ways to change what is checked versus what is acted on: VMID/name confusion, a tag or pool changed between check and use, a guest that migrates, clone/restore/rollback paths, or tools that skip the guard.
- **Change-set lifecycle.** plan, approve, apply. The approval digest binds the owner, device, expected fingerprint, actions and stored preview; apply must re-check the guest fingerprint and refuse a moved guest or a swapped preview. The seven delete/restore/rollback names are scopes reached only through `plan_proxmox_destroy`, never direct tools. Self-approval must be refused except on the documented lab-mode path for protected guests.
- **API request construction.** Paths are built from templates in `catalog.rs` and expanded with validated values, with query values percent-encoded. Any caller-controlled value that can add path segments, `..`, extra query parameters or other API endpoints than the tool names is critical. Guest-addressed tools must resolve the node server-side, never from the caller.
- **`download_iso` URL handling.** The URL is passed to Proxmox, which fetches it. Check scheme, host and checksum validation, and whether a caller can reach internal addresses or other schemes the operator did not intend.
- **TLS.** There is no insecure-skip-verify at any layer. Per-cluster CA pinning via `ca_pem_path`. Any path that disables or weakens certificate or hostname verification is critical.
- **Secret handling and redaction.** Proxmox API token secrets and bearer tokens must not appear in logs, audit records, previews, error messages or tool responses; outbound secrets are zeroized and have no Debug/Serialize. Audit log integrity, including optional PII redaction.
- **Config and credential loaders.** `0600`, regular file, expected owner, `O_NOFOLLOW` checks.

Less important: CLI help text, README and docs, packaging scripts under `packaging/` and `docs/`, the Dockerfile at the repo root (release image) and tests/test helpers (including the `testing` feature and `rcgen`, which must not appear in release builds). Code in dependencies (mecmcp, rmcp, axum, rustls) is out of scope except for how this repo calls it.

## How to exercise it
- `cargo test --workspace --locked` runs the full offline suite. `crates/rust-proxmoxmcp-core/tests/` has unit-level tests (authorization, destructive guards, fingerprints, waivers, adversarial inputs, resolution). `crates/rust-proxmoxmcp/tests/` has end-to-end server tests (change sets, firewall reads and writes, guest-scope listing, direct-commit gate, HA rules, provisioning) driven against a stub Proxmox API; no real cluster is needed.
- The `testing` feature builds a stub Proxmox backend and self-signed certificates for tests only. A real Proxmox cluster is not available in the scan; reason from the stub and the code.
- To run the server: `rust-proxmoxmcp --transport streamable-http --tokens-file <tokens.json> --clusters-file <clusters.json>` (see docs/reference.md, "Authorization model" and "Configuration").

## How you rate severity
- **Critical:** bearer-token authentication bypass; a token reaching a tool, cluster or guest outside its tool scope, device scope or grant; a wildcard scope reaching a mutating tool; approval bypass (apply without a valid, matching approval, digest or fingerprint check bypassed, stale preview substituted after approval, self-approval where it is refused); bypass of the destroy path or the protected-guest guard; path, query or request injection that reaches a different Proxmox API endpoint than the tool intends; SSRF through `download_iso` or any other attacker-influenced URL; TLS or CA-pinning verification bypass; any Proxmox-changing action firing without the caller's explicit intent.
- **High:** credential leakage (Proxmox API token secret, bearer token) into logs, the audit trail, previews, errors or tool responses; audit tampering or suppression of audit records; config/credential loader checks that can be bypassed (symlink, wrong owner or mode) to read or substitute secrets; information disclosure about guests outside a token's scope.
- **Medium:** denial of service reachable by an authenticated or unauthenticated client (resource exhaustion, panics from malformed input, unbounded state growth, a hung change set).
- **Low or out of scope:** problems that need an already fully privileged token (`tools: ["*"]` plus explicit write tools, `guests: ["*"]`, destructive tier) and merely use that privilege; problems that need write access to the operator's config, secret, state or audit files, or the host; behavior that is only reachable with documented insecure flags (`--lab-mode`, `--allow-insecure-bind`, `--allow-no-auth`) unless it breaks a guarantee documented for that flag (for example, lab mode waiving approval for an ordinary, non-protected guest, or `--allow-no-auth` permitting a write tool). Report these as low at most.

## Anything to leave alone
- Do not report that the server can destroy guests when a fully privileged, correctly approved change set says so; that is the product.
- Proxmox VE itself, the mecmcp crates and third-party dependencies: report only a misuse here, not a bug in them.
- Known advisories already tracked by `cargo deny`/`cargo audit` in CI.
- Deliberately absent features (for example `execute_vm_command`) are not vulnerabilities.
- Test-only code and the `testing` feature, as long as it stays out of the release dependency tree.
