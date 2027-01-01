#!/usr/bin/env bash
# Run the packaged installer for real: must install on Debian 13, refuse elsewhere.
# Usage: distribution-smoke.sh <tarball from scripts/package-lxc.sh>   (needs docker)
set -euo pipefail

work="$(mktemp -d)"
container=''
trap 'rm -rf "$work"; [ -z "$container" ] || docker rm -f "$container" >/dev/null' EXIT

fail() {
    printf 'distribution-smoke: FAIL: %s\n' "$*" >&2
    exit 1
}

tar -xzf "$1" -C "$work"
package="$(echo "$work"/rust-proxmoxmcp_*)"

for image in debian:12 ubuntu:24.04; do
    output="$(docker run --rm -v "$package:/pkg:ro" -w /pkg "$image" sh -c \
        './packaging/lxc/install.sh; echo "status=$?"; ls -d /etc/proxmoxmcp /usr/local/bin/rust-proxmoxmcp 2>/dev/null; true' 2>&1)"
    printf '%s\n' "$output"
    grep -q 'requires Debian 13' <<<"$output" || fail "$image: no OS refusal message"
    grep -qx 'status=1' <<<"$output" || fail "$image: installer did not exit 1"
    ! grep -q '^/' <<<"$output" || fail "$image: refused install left files behind"
    echo "OK: $image refused"
done

# The installer needs a running systemd, as a real LXC has; the stock image has none.
docker build -q -t proxmoxmcp-smoke:debian13 - <<'DOCKERFILE'
FROM debian:13
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv \
    && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket getty.target console-getty.service
CMD ["/sbin/init"]
DOCKERFILE
container="$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v "$package:/pkg:ro" proxmoxmcp-smoke:debian13)"

in_container() {
    docker exec -w /pkg "$container" "$@"
}

for _ in $(seq 60); do
    state="$(in_container systemctl is-system-running 2>/dev/null || true)"
    case "$state" in running | degraded) break ;; esac
    sleep 1
done
case "$state" in running | degraded) ;; *) fail "systemd did not boot (state: $state)" ;; esac

in_container ./packaging/lxc/install.sh | tee "$work/install.log"

# Take the command from the installer's own output, continuation lines included.
token_command="$(awk '/rust-proxmoxmcp token add/ { on = 1 } on { print; if (!/\\$/) exit }' "$work/install.log")"
[ -n "$token_command" ] || fail "installer printed no token add command"
in_container sh -ec "$token_command" >/dev/null
in_container grep -q '"guests"' /var/lib/proxmoxmcp/tokens.json || fail "minted token carries no guest grant"
in_container runuser -u proxmoxmcp -- test -r /var/lib/proxmoxmcp/tokens.json \
    || fail "the service user cannot read tokens.json after token add"
echo "OK: printed token add command works"

# Make clusters.json differ from the example, so a re-copy would be detected.
in_container sh -c 'echo >> /etc/proxmoxmcp/clusters.json'
# shellcheck disable=SC2016 # expands in the container
config_state() {
    in_container sh -ec 'cd /etc/proxmoxmcp
        for file in clusters.json audit-hmac.key /var/lib/proxmoxmcp/tokens.json; do
            sha256sum "$file"; stat -c "%U:%G %a %n" "$file"
        done'
}
before="$(config_state)"
in_container ./packaging/lxc/install.sh >/dev/null
[ "$before" = "$(config_state)" ] || fail "re-running the installer changed the config"
echo "OK: re-run kept the config byte for byte"
