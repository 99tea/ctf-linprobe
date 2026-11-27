#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

set -uo pipefail
source "$LIB_DIR/common.sh"

section "05 - Processos em execução e serviços"

found=0
info "Processos com argumentos potencialmente sensíveis."

while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    warn "Processo com possível material sensível em argumentos: $line"
    found=1
done < <(
    ps auxww 2>/dev/null | \
        grep -Ei '(password=|passwd=|token=|api[_-]?key=|secret=|--config|\.env)' | \
        grep -vE 'grep|05_processes_services' | limit_lines
)

info "Processos executados por root a partir de diretórios incomuns."
while IFS= read -r line; do
    user="$(echo "$line" | awk '{print $1}')"
    cmd="$(echo "$line" | cut -d" " -f11-)"
    if [[ "$user" == "root" && "$cmd" =~ (/tmp/|/var/tmp/|/dev/shm/|/home/) ]]; then
        finding "Processo root em caminho incomum: $line"
        found=1
    fi
done < <(ps auxww 2>/dev/null | tail -n +2 | limit_lines)

if command_exists systemctl; then
    info "Serviços ativos com possíveis referências locais de vulnerabilidade."
    while IFS= read -r service; do
        [[ -z "$service" ]] && continue
        service_name="${service%.service}"
        hint="$(lookup_service_hint "$service_name" || true)"
        if [[ -n "$hint" ]]; then
            finding "Referência local para serviço '$service_name': $hint"
            found=1
        fi
    done < <(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | limit_lines)
fi

if [[ "${ONLINE_LOOKUP:-0}" -eq 1 ]]; then
    info "Modo online solicitado. Consulte CVEs manualmente usando versões confirmadas."
    info "A ferramenta permanece offline-first para evitar dependência de rede/API."
fi

[[ "$found" -eq 0 ]] && none "Nenhum processo/serviço de alto interesse correlacionado."
