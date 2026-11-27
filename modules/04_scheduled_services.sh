#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "04 - Tarefas agendadas e serviços"

found=0

check_exec_target() {
    local target="$1"
    case "$target" in
        /dev/*|/proc/*|/sys/*|/run/*) return 0 ;;  # FIX2: ignorar pseudo-filesystems
    esac
    [[ -z "$target" ]] && return 0
    [[ "$target" != /* ]] && return 0
    if [[ -e "$target" && -w "$target" ]]; then
        finding "Executável/script de serviço gravável: $(safe_stat "$target")"
        found=1
    fi
    parent="$(dirname "$target")"
    if [[ -d "$parent" && -w "$parent" ]]; then
        finding "Diretório pai gravável para executável de serviço: $(safe_stat "$parent")"
        found=1
    fi
}

info "Inspecionando crontabs e diretórios cron."
for cronfile in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
    [[ -f "$cronfile" && -r "$cronfile" ]] || continue
    if grep -Ev '^[[:space:]]*($|#)' "$cronfile" 2>/dev/null | head -n 1 >/dev/null; then
        warn "Arquivo cron ativo: $(safe_stat "$cronfile")"
        found=1
        while IFS= read -r path; do
            check_exec_target "$path"
        done < <(grep -Eo '(/[A-Za-z0-9_./-]+)' "$cronfile" 2>/dev/null | sort -u)
    fi
done

if command_exists systemctl; then
    info "Enumerando units systemd habilitadas e seus ExecStart."
    while IFS= read -r unit; do
        [[ -z "$unit" ]] && continue
        service_file="$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null || true)"
        [[ -f "$service_file" ]] || continue
        if [[ -w "$service_file" ]]; then
            finding "Unit systemd gravável: $(safe_stat "$service_file")"
            found=1
        fi
        while IFS= read -r target; do
            check_exec_target "$target"
        done < <(extract_service_exec_paths "$service_file")
    done < <(systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | limit_lines)

    while IFS= read -r timer; do
        [[ -n "$timer" ]] && warn "Timer systemd ativo: $timer"
    done < <(systemctl list-timers --all --no-legend 2>/dev/null | awk '{print $1}' | limit_lines)
else
    info "systemctl não está disponível."
fi

[[ "$found" -eq 0 ]] && none "Nenhuma cadeia cron/systemd gravável foi identificada."
