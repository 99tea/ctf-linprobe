#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "03 - Arquivos e diretórios graváveis"

found=0

# ---------- PATH gravável (mas ignora HOME do usuário) ----------
info "Diretórios graváveis relevantes no PATH."
IFS=':' read -r -a path_dirs <<< "${PATH:-}"
declare -A seen_path
for dir in "${path_dirs[@]}"; do
    [[ -z "$dir" ]] && dir="."
    [[ -d "$dir" ]] || continue
    [[ -n "${seen_path[$dir]:-}" ]] && continue
    seen_path["$dir"]=1

    # Ignora HOME do próprio usuário (é dele, não é privesc)
    if [[ -n "${HOME:-}" && "$dir" == "$HOME"* ]]; then
        continue
    fi

    if [[ -w "$dir" ]]; then
        finding "Diretório do PATH gravável: $(safe_stat "$dir")"
        found=1
    fi
done

# ---------- arquivos sensíveis graváveis ----------
info "Buscando arquivos graváveis em áreas comuns de aplicação."
for root in /etc /opt /srv /usr/local /var/www /var/spool/cron "$HOME"; do
    [[ -d "$root" ]] || continue
    while IFS= read -r file; do
        is_virtual_or_noisy_path "$file" && continue
        case "$file" in
            *.sh|*.py|*.pl|*.rb|*.php|*.service|*.timer|*/cron.*|*/crontab|*/sudoers.d/*)
                finding "Arquivo potencialmente sensível gravável: $(safe_stat "$file")"
                found=1
                ;;
        esac
    done < <(
        find "$root" -xdev -maxdepth "$SEARCH_DEPTH" -type f -writable -print 2>/dev/null \
            | limit_lines
    )
done

# ---------- world-writable SEM sticky bit ----------
info "Buscando diretórios world-writable sem sticky bit."
while IFS= read -r dir; do
    perms="$(stat -Lc '%a' "$dir" 2>/dev/null || true)"
    [[ -z "$perms" ]] && continue

    # Aceita 3 ou 4 dígitos (ex: 777, 1777, 2777, 3777).
    if [[ "$perms" =~ ^([0-7]{0,1})([0-7]{3})$ ]]; then
        special="${BASH_REMATCH[1]:-0}"
        sticky=$(( (special & 2) != 0 ? 1 : 0 ))   # bit sticky no dígito especial
        # sticky está no dígito especial (primeiro dígito), valor 1xxx.
        # no dígito especial: sticky = bit 1 (valor 1)
        if (( (special & 1) == 1 )); then
            continue
        fi
        # fallback: verifica via stat se sticky está ativo
    fi
    # checagem definitiva com stat: "1" no fim do campo de perms especiais
    if [[ "$(stat -Lc '%A' "$dir" 2>/dev/null)" == *t* || "$(stat -Lc '%A' "$dir" 2>/dev/null)" == *T* ]]; then
        continue
    fi

    warn "Diretório world-writable sem sticky bit: $(safe_stat "$dir")"
    found=1
done < <(
    find / -xdev -type d -perm -0002 -print 2>/dev/null | limit_lines
)

[[ "$found" -eq 0 ]] && none "Nenhum caminho gravável de alto interesse encontrado."
