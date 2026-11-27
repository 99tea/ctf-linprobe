#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "09 - Containers, virtualização e mounts"

found=0

if [[ -f /.dockerenv ]]; then
    finding "Indicador Docker detectado: /.dockerenv"
    found=1
fi

if [[ -r /proc/1/cgroup ]]; then
    if grep -qiE 'docker|containerd|kubepods|lxc|podman' /proc/1/cgroup; then
        finding "Indicador de container em /proc/1/cgroup:"
        grep -Ei 'docker|containerd|kubepods|lxc|podman' /proc/1/cgroup | limit_lines
        found=1
    fi
fi

for socket in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock; do
    if [[ -S "$socket" ]]; then
        if [[ -r "$socket" || -w "$socket" ]]; then
            finding "Socket de runtime acessível: $(safe_stat "$socket")"
            found=1
        else
            warn "Socket de runtime presente, porém sem acesso atual: $(safe_stat "$socket")"
        fi
    fi
done

info "Mounts potencialmente relevantes."
while IFS= read -r line; do
    if echo "$line" | grep -qE ' /(host|mnt|media|workspace|app|var/lib/docker|var/run/docker.sock)'; then
        warn "Mount relevante: $line"
        found=1
    fi
done < <(mount 2>/dev/null | limit_lines)

if command_exists systemd-detect-virt; then
    info "Virtualização detectada: $(systemd-detect-virt 2>/dev/null || true)"
fi

[[ "$found" -eq 0 ]] && none "Nenhum indicador forte de container/runtime compartilhado encontrado."
