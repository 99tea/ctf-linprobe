#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "02 - Permissões: sudo, SUID/SGID e capabilities"

found=0

# ---------- sudo ----------
if command_exists sudo; then
    info "Consultando sudo -l (pode solicitar senha dependendo da política)."
    sudo_out="$(timeout 8 sudo -n -l 2>&1 || true)"

    if echo "$sudo_out" | grep -qiE '(may run|NOPASSWD|ALL|sudoers)'; then
        finding "Regras sudo identificadas:"
        echo "$sudo_out" | sed 's/^/    /'
        found=1

        # Extrai COMANDOS (não diretórios do secure_path).
        # Linhas de regra "may run" contêm o comando após ": " ou "NOPASSWD: ".
        # Filtramos apenas tokens que começam com "/" e NÃO são diretórios conhecidos.
        while IFS= read -r command_path; do
            [[ -z "$command_path" ]] && continue
            base="$(basename "$command_path")"
            # ignora diretórios-base e "ALL"
            case "$base" in
                bin|sbin|usr|etc|lib|lib64|local|share|ALL|"") continue ;;
            esac
            [[ "$command_path" == */* ]] || continue
            if lookup_gtfo_sudo "$base" >/dev/null; then
                warn "Binário sudo potencialmente relevante para GTFOBins: $base ($command_path)"
            fi
        done < <(
            printf '%s\n' "$sudo_out" \
              | grep -E 'may run|NOPASSWD' \
              | grep -oE '/[A-Za-z0-9_./-]+' \
              | sort -u
        )
    elif echo "$sudo_out" | grep -qi "password is required"; then
        info "sudo existe, mas requer senha para listar regras."
    else
        none "Nenhuma regra sudo acessível sem interação."
    fi
else
    none "sudo não está disponível."
fi

# ---------- SUID / SGID ----------
info "Buscando binários SUID/SGID fora de caminhos virtuais."

# timeout interno de 20s para não estourar o timeout do módulo
while IFS= read -r file; do
    is_virtual_or_noisy_path "$file" && continue
    binary="$(basename "$file")"
    perms="$(safe_stat "$file")"
    if lookup_gtfo_suid "$binary" >/dev/null; then
        finding "SUID/SGID associado a referência GTFOBins: $perms"
    else
        warn "SUID/SGID encontrado: $perms"
    fi
    found=1
done < <(
    timeout 20 find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null \
        | limit_lines
)

# ---------- capabilities ----------
if command_exists getcap; then
    info "Enumerando file capabilities."
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        caps="${line#* }"
        critical=0
        for cap in cap_setuid cap_setgid cap_sys_admin cap_dac_override cap_dac_read_search cap_sys_ptrace cap_net_raw; do
            if echo "$caps" | grep -qw "$cap"; then
                if is_critical_capability "$cap" >/dev/null; then
                    critical=1
                fi
            fi
        done
        if [[ "$critical" -eq 1 ]]; then
            finding "Capability crítica: $line"
        else
            warn "Capability encontrada: $line"
        fi
        found=1
    done < <(timeout 15 getcap -r / 2>/dev/null | limit_lines)
else
    info "getcap não está instalado."
fi

[[ "$found" -eq 0 ]] && none "Nenhum SUID/SGID/capability relevante identificado."
