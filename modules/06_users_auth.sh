#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "06 - Usuários, grupos e autenticação"

found=0
info "Contas com shell interativo."

while IFS=: read -r user _ uid gid gecos home shell; do
    [[ "$shell" =~ /(bash|zsh|fish|sh|ksh)$ ]] || continue
    if [[ "$uid" -eq 0 ]]; then
        finding "Conta UID 0: user=$user home=$home shell=$shell"
        found=1
    elif [[ "$uid" -ge 1000 ]]; then
        warn "Usuário interativo: user=$user uid=$uid gid=$gid home=$home shell=$shell"
    fi
done < /etc/passwd

for group in sudo wheel adm docker lxd libvirt kvm disk shadow root; do
    entry="$(getent group "$group" 2>/dev/null || true)"
    [[ -n "$entry" ]] || continue
    members="$(echo "$entry" | awk -F: '{print $4}')"
    if [[ -n "$members" ]]; then
        finding "Grupo potencialmente privilegiado '$group': $members"
        found=1
    fi
done

if [[ -r /etc/sudoers ]]; then
    if grep -RInE 'NOPASSWD|!authenticate|SETENV' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n "$MAX_RESULTS" >/dev/null; then
        finding "Diretivas sudo potencialmente permissivas:"
        grep -RInE 'NOPASSWD|!authenticate|SETENV' /etc/sudoers /etc/sudoers.d 2>/dev/null | limit_lines
        found=1
    fi
fi

for sshdir in /root/.ssh /home/*/.ssh "$HOME/.ssh"; do
    [[ -d "$sshdir" ]] || continue
    for key in "$sshdir"/id_* "$sshdir"/authorized_keys; do
        [[ -f "$key" && -r "$key" ]] || continue
        finding "Material SSH legível: $(safe_stat "$key")"
        found=1
    done
done

if [[ -r /etc/pam.d/common-auth ]]; then
    if grep -qE 'pam_permit\.so|pam_listfile\.so' /etc/pam.d/common-auth 2>/dev/null; then
        warn "Configuração PAM merece revisão: /etc/pam.d/common-auth"
        found=1
    fi
fi

[[ "$found" -eq 0 ]] && none "Nenhum indício forte em usuários, grupos ou autenticação."
