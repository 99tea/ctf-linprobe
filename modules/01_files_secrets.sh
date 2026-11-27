#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "01 - Arquivos, segredos e pistas"

declare -a roots
while IFS= read -r root; do roots+=("$root"); done < <(safe_find_roots)

found=0
info "Buscando nomes de arquivos relevantes em raízes controladas."

for root in "${roots[@]}"; do
    while IFS= read -r file; do
        is_virtual_or_noisy_path "$file" && continue
        if is_sensitive_filename "$file"; then
            finding "$(safe_stat "$file")"
            found=1
        fi
    done < <(
        find "$root" -xdev -maxdepth "$SEARCH_DEPTH" -type f -readable \
            \( \
                -iname '*secret*' -o -iname '*credential*' -o -iname '*password*' \
                -o -iname '*passwd*' -o -iname '*token*' -o -iname '*api*key*' \
                -o -iname '*.pem' -o -iname '*.key' -o -iname '*.p12' \
                -o -iname '*.pfx' -o -iname '*.kdbx' -o -iname '*.bak' \
                -o -iname '*.backup' -o -iname '*.old' -o -iname '*.orig' \
                -o -iname '*.sql' -o -iname '*.sqlite' -o -iname '*.db' \
                -o -iname '.bash_history' -o -iname '.zsh_history' \
                -o -iname 'id_rsa' -o -iname 'id_ed25519' \
                -o -iname 'authorized_keys' -o -iname '.env' \
            \) -print 2>/dev/null | limit_lines
    )
done

info "Procurando indicadores de segredos sem exibir valores completos."

secret_regex='(password|passwd|secret|token|api[_-]?key|aws_access_key|private[_-]?key)[[:space:]]*[:=]'

# Exclusões ruidosas: libs Python, node_modules, templates, go, vendor, caches
EXCLUDES=(
    --exclude-dir=proc
    --exclude-dir=sys
    --exclude-dir=dev
    --exclude-dir=run
    --exclude-dir=snap
    --exclude-dir=.cache
    --exclude-dir=node_modules
    --exclude-dir=site-packages
    --exclude-dir=dist-packages
    --exclude-dir=vendor
    --exclude-dir=.git
    --exclude-dir=go
    --exclude-dir=.npm
    --exclude-dir=.cargo
    --exclude-dir=.rustup
    --exclude-dir=.local
    --exclude='*.log'
    --exclude='*.gz'
    --exclude='*.min.js'
    --exclude='*.map'
    # FIX3A: exclusões extras (CTF tools, exploits, wordlists)
    --exclude-dir=tools
    --exclude-dir=exploitdb
    --exclude-dir=wordlists
    --exclude-dir=SecLists
    --exclude-dir=seclists
    --exclude-dir=PayloadsAllTheThings
    --exclude-dir=payloads
    --exclude-dir=payloadsallthethings
    --exclude-dir=nuclei-templates
    --exclude-dir=hacktricks
    --exclude-dir=spray
    --exclude-dir=_MEI
    --exclude-dir=__pycache__
    --exclude='_MEI*'
)

for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    while IFS=: read -r file line content; do
        is_virtual_or_noisy_path "$file" && continue
        [[ -z "$file" ]] && continue
        snippet="$(printf '%s' "$content" | sed -E 's/([:=])[[:space:]]*.*/\1 ***REDACTED***/')"
        finding "Possível segredo em ${file}:${line} -> ${snippet}"
        found=1
    done < <(grep -RInE "${EXCLUDES[@]}" "$secret_regex" "$root" 2>/dev/null | limit_lines)
done

for history in "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.mysql_history" "$HOME/.psql_history"; do
    if [[ -r "$history" ]]; then
        if grep -Ein '(password|passwd|token|secret|sshpass|mysql.*-p|curl.*-u)' "$history" 2>/dev/null | head -n 10 >/dev/null; then
            warn "Histórico legível com comandos potencialmente sensíveis: $history"
            found=1
        fi
    fi
done

[[ "$found" -eq 0 ]] && none "Nenhum arquivo ou padrão sensível relevante encontrado."
