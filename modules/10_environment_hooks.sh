#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "10 - Ambiente, PATH e hooks"

found=0

info "Variáveis de ambiente potencialmente relevantes."
while IFS='=' read -r key value; do
    case "$key" in
        PATH|LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PYTHONHOME|PERL5LIB|RUBYLIB|GEM_PATH|BASH_ENV|ENV|PROMPT_COMMAND)
            warn "$key=$(mask_value "$value")"
            ;;
    esac
done < <(env)

# ---------- PATH gravável (ignora HOME do usuário) ----------
IFS=':' read -r -a path_dirs <<< "${PATH:-}"
declare -A seen_dir
for dir in "${path_dirs[@]}"; do
    [[ -z "$dir" ]] && dir="."

    if [[ "$dir" == "." ]]; then
        finding "PATH contém diretório atual (.)."
        found=1
        continue
    fi

    [[ -n "${seen_dir[$dir]:-}" ]] && continue
    seen_dir["$dir"]=1

    if [[ ! -d "$dir" ]]; then
        warn "Entrada PATH inexistente: $dir"
        continue
    fi

    # Ignora HOME do próprio usuário: é dele mesmo, não é privesc
    if [[ -n "${HOME:-}" && "$dir" == "$HOME"* ]]; then
        continue
    fi

    if [[ -w "$dir" ]]; then
        finding "Entrada PATH gravável: $(safe_stat "$dir")"
        found=1
    fi
done

# ---------- hooks de shell ----------
for hook in \
    /etc/profile /etc/bash.bashrc /etc/bashrc \
    "$HOME/.profile" "$HOME/.bashrc" "$HOME/.bash_profile" \
    "$HOME/.zshrc" "$HOME/.zprofile"; do

    [[ -f "$hook" ]] || continue

    # hook do próprio HOME: só avisa se for world-writable ou de outro owner
    if [[ -n "${HOME:-}" && "$hook" == "$HOME"* ]]; then
        owner="$(stat -Lc '%U' "$hook" 2>/dev/null || true)"
        perms="$(stat -Lc '%A' "$hook" 2>/dev/null || true)"
        if [[ "$owner" == "$(current_user)" ]]; then
            # seu próprio hook: só destaca se 666 ou 777 (world-writable)
            case "$perms" in
                *w*w*w*)
                    finding "Hook do usuário WORLD-writable: $(safe_stat "$hook")"
                    found=1
                    ;;
                *)
                    info "Hook do usuário (ok): $(safe_stat "$hook")"
                    ;;
            esac
        else
            finding "Hook em \$HOME com owner diferente: $(safe_stat "$hook")"
            found=1
        fi
        continue
    fi

    # hooks de sistema
    if [[ -w "$hook" ]]; then
        finding "Hook de shell gravável (sistema): $(safe_stat "$hook")"
        found=1
    else
        info "Hook encontrado: $(safe_stat "$hook")"
    fi
done

# ---------- LD_PRELOAD / BASH_ENV ----------
if [[ -n "${LD_PRELOAD:-}" ]]; then
    finding "LD_PRELOAD está definido no ambiente atual."
    found=1
fi

if [[ -n "${BASH_ENV:-}" && -r "${BASH_ENV:-}" ]]; then
    finding "BASH_ENV aponta para arquivo legível: $(safe_stat "$BASH_ENV")"
    found=1
fi

[[ "$found" -eq 0 ]] && none "Nenhuma condição forte relacionada a PATH, ambiente ou hooks."
