#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "07 - Kernel, SO e indícios de exploits locais"

found=0
kernel="$(uname -r 2>/dev/null || echo unknown)"
info "Kernel: $kernel"
info "Sistema: $(uname -a 2>/dev/null || true)"

if [[ -r /etc/os-release ]]; then
    info "Distribuição:"
    grep -E '^(PRETTY_NAME|ID|VERSION_ID)=' /etc/os-release 2>/dev/null | sed 's/^/    /'
fi

if [[ -r /proc/sys/kernel/randomize_va_space ]]; then
    aslr="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"
    case "$aslr" in
        0) warn "ASLR desabilitado." ; found=1 ;;
        1) warn "ASLR parcial." ;;
        2) info "ASLR habilitado." ;;
    esac
fi

if [[ -r /proc/sys/kernel/yama/ptrace_scope ]]; then
    info "ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)"
fi

if command_exists lsmod; then
    if lsmod 2>/dev/null | grep -qE '^(overlay|vboxguest|vmwgfx|xen_)'; then
        warn "Módulos de virtualização/container detectados."
    fi
fi

hint="$(lookup_kernel_hint "$kernel" || true)"
if [[ -n "$hint" ]]; then
    finding "Referência local de risco para família de kernel:"
    echo "$hint" | sed 's/^/    /'
    warn "Valide distribuição, configuração, backports e impacto de estabilidade antes de qualquer teste."
    found=1
else
    none "Nenhuma referência local correspondente ao kernel na base reduzida."
fi

if [[ -r /proc/cmdline ]]; then
    info "Boot cmdline: $(cat /proc/cmdline 2>/dev/null)"
fi

[[ "$found" -eq 0 ]] && info "Sem correlação local conclusiva; a ausência de indicação não significa ausência de risco."
