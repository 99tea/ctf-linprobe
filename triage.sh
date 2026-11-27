#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

# ctf-linprobe/triage.sh
#
# Orquestrador principal.
# Uso:
#   ./triage.sh --all
#   ./triage.sh --module 02
#   ./triage.sh --module 01,03,08
#   ./triage.sh --list
#
# Requer: bash, find, awk, grep, sed, timeout (opcional, recomendado)

set -uo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$BASE_DIR/modules"
LIB_DIR="$BASE_DIR/lib"
DATA_DIR="$BASE_DIR/data"

source "$LIB_DIR/common.sh"

MODULE_TIMEOUT="${MODULE_TIMEOUT:-25}"
MAX_RESULTS="${MAX_RESULTS:-80}"
SEARCH_DEPTH="${SEARCH_DEPTH:-5}"
ONLINE_LOOKUP=0
ONLY_MODULES=""
RUN_ALL=0

usage() {
    cat <<EOF
Uso:
  $0 --all [opções]
  $0 --module 01,02,08 [opções]
  $0 --list

Opções:
  --all                    Executa os 10 módulos.
  --module LISTA           Executa módulos específicos. Ex.: 01,02,08
  --list                   Lista os módulos disponíveis.
  --timeout SEGUNDOS       Timeout individual por módulo. Padrão: 25.
  --max-results N          Máximo de itens por categoria. Padrão: 80.
  --depth N                Profundidade máxima para buscas. Padrão: 5.
  --online                 Permite consultas online opcionais/cache.
  --quiet                  Remove mensagens informativas.
  --help                   Exibe esta ajuda.

Variáveis de ambiente:
  MODULE_TIMEOUT=25
  MAX_RESULTS=80
  SEARCH_DEPTH=5
  TRIAGE_QUIET=1
  TRIAGE_EXTRA_EXCLUDES="/mnt,/media"

Exemplos:
  ./triage.sh --all
  ./triage.sh --module 02 --timeout 15
  ./triage.sh --module 01,03 --depth 4 --max-results 30
EOF
}

list_modules() {
    cat <<EOF
01 - Arquivos, segredos e pistas
02 - Permissões: sudo, SUID/SGID e capabilities
03 - Arquivos e diretórios graváveis
04 - Tarefas agendadas e serviços
05 - Processos em execução e serviços
06 - Usuários, grupos e autenticação
07 - Kernel, SO e indícios de exploits locais
08 - Rede, sockets e serviços internos
09 - Containers, virtualização e mounts
10 - Ambiente, PATH e hooks
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)          RUN_ALL=1 ;;
        --module)       ONLY_MODULES="${2:-}"; shift ;;
        --timeout)      MODULE_TIMEOUT="${2:-25}"; shift ;;
        --max-results)  MAX_RESULTS="${2:-80}"; shift ;;
        --depth)        SEARCH_DEPTH="${2:-5}"; shift ;;
        --online)       ONLINE_LOOKUP=1 ;;
        --quiet)        export TRIAGE_QUIET=1 ;;
        --list)         list_modules; exit 0 ;;
        --help|-h)      usage; exit 0 ;;
        *) echo "[!] Argumento desconhecido: $1" >&2; usage; exit 1 ;;
    esac
    shift
done

if [[ "$RUN_ALL" -eq 0 && -z "$ONLY_MODULES" ]]; then
    echo "[!] Escolha --all ou --module." >&2
    usage
    exit 1
fi

export BASE_DIR MODULE_DIR LIB_DIR DATA_DIR
export MODULE_TIMEOUT MAX_RESULTS SEARCH_DEPTH ONLINE_LOOKUP

print_banner
info "Host: $(hostname 2>/dev/null || echo unknown)"
info "Usuário: $(id 2>/dev/null || true)"
info "Timeout por módulo: ${MODULE_TIMEOUT}s"
info "Máximo por categoria: ${MAX_RESULTS}"
info "Modo online: $([[ "$ONLINE_LOOKUP" -eq 1 ]] && echo habilitado || echo desabilitado)"
echo

declare -a selected_modules

if [[ "$RUN_ALL" -eq 1 ]]; then
    selected_modules=(
        "01_files_secrets.sh"
        "02_permissions.sh"
        "03_writable_paths.sh"
        "04_scheduled_services.sh"
        "05_processes_services.sh"
        "06_users_auth.sh"
        "07_kernel_os.sh"
        "08_network_sockets.sh"
        "09_containers_mounts.sh"
        "10_environment_hooks.sh"
    )
else
    IFS="," read -r -a requested <<< "$ONLY_MODULES"
    for id in "${requested[@]}"; do
        id="$(echo "$id" | tr -d "[:space:]")"
        candidate="$(find "$MODULE_DIR" -maxdepth 1 -type f -name "${id}_*.sh" -printf "%f\n" 2>/dev/null | head -n1)"
        if [[ -z "$candidate" ]]; then
            warn "Módulo inválido ou não encontrado: $id"
        else
            selected_modules+=("$candidate")
        fi
    done
fi

if [[ "${#selected_modules[@]}" -eq 0 ]]; then
    echo "[!] Nenhum módulo válido selecionado." >&2
    exit 1
fi

for module in "${selected_modules[@]}"; do
    module_path="$MODULE_DIR/$module"
    module_name="${module%.sh}"

    echo
    section "Executando: $module_name"

    if command -v timeout >/dev/null 2>&1; then
        timeout --preserve-status "${MODULE_TIMEOUT}s" bash "$module_path"
        rc=$?
    else
        warn "Comando timeout ausente; executando sem limite externo."
        bash "$module_path"
        rc=$?
    fi

    case "$rc" in
        0)         info "Módulo finalizado." ;;
        124|137)   warn "Módulo excedeu o timeout de ${MODULE_TIMEOUT}s." ;;
        *)         warn "Módulo terminou com código: $rc" ;;
    esac
done

echo
section "Execução concluída"
info "Revise primeiro os itens marcados com [+]."
info "Resultados são indícios; valide permissões, ownership e cadeia de execução manualmente."
