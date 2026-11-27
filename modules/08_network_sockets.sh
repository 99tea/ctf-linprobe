#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "08 - Rede, sockets e serviços internos"

found=0

if command_exists ss; then
    info "Sockets TCP/UDP em escuta."
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if echo "$line" | grep -qE '127\.0\.0\.1|::1'; then
            finding "Serviço acessível apenas localmente: $line"
        else
            warn "Socket em escuta: $line"
        fi
        found=1
    done < <(ss -lntup 2>/dev/null | tail -n +2 | limit_lines)
elif command_exists netstat; then
    warn "ss indisponível; usando netstat."
    netstat -lntup 2>/dev/null | limit_lines
else
    none "Nem ss nem netstat estão disponíveis."
fi

info "Sockets Unix de interesse."
while IFS= read -r socket; do
    case "$socket" in
        *docker.sock*|*containerd.sock*|*podman.sock*|*mysql.sock*|*postgresql*|*redis.sock*|*php*.sock*)
            finding "Socket Unix relevante: $socket"
            found=1
            ;;
    esac
done < <(find /run /var/run /tmp -type s -print 2>/dev/null | limit_lines)

if command_exists ip; then
    info "Rotas:"
    ip route 2>/dev/null | limit_lines
fi

[[ "$found" -eq 0 ]] && none "Nenhum socket ou serviço interno de alto interesse identificado."
