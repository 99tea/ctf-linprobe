#!/usr/bin/env bash

# ctf-linprobe - https://github.com/99tea/ctf-linprobe
# CTF PrivEsc Triage (offline-first, sem exploração)

# ------------------------------------------------------------------------------

# Biblioteca compartilhada.

set -uo pipefail

: "${BASE_DIR:=.}"
: "${DATA_DIR:=$BASE_DIR/data}"
: "${MAX_RESULTS:=80}"
: "${SEARCH_DEPTH:=5}"
: "${TRIAGE_QUIET:=0}"

RED=$'\033[0;31m'
YELLOW=$'\033[0;33m'
GREEN=$'\033[0;32m'
BLUE=$'\033[0;34m'
GRAY=$'\033[0;90m'
RESET=$'\033[0m'
BOLD=$'\033[1m'

print_banner() {
    cat <<EOF
${BOLD}${BLUE}
   ____ _____ _____   ____       _
  / ___|_   _|  ___| |  _ \ _ __(_)_   _____  ___
 | |     | | | |_    | |_) | __| \ \ / / _ \/ __|
 | |___  | | |  _|   |  __/| |  | |\ V /  __/\__ \
  \____| |_| |_|     |_|   |_|  |_| \_/ \___||___/
${RESET}
EOF
}

section() { echo "${BOLD}${BLUE}==> $1${RESET}"; }
finding() { echo "${GREEN}[+]${RESET} $*"; }
warn()    { echo "${YELLOW}[!]${RESET} $*"; }
info()    { [[ "$TRIAGE_QUIET" == "1" ]] && return 0; echo "${BLUE}[i]${RESET} $*"; }
none()    { echo "${GRAY}[-]${RESET} $*"; }

command_exists() { command -v "$1" >/dev/null 2>&1; }
limit_lines()    { head -n "${MAX_RESULTS}"; }
current_uid()    { id -u 2>/dev/null || echo 99999; }
current_user()   { id -un 2>/dev/null || echo unknown; }
is_root()        { [[ "$(current_uid)" -eq 0 ]]; }
safe_stat()      { stat -Lc '%A %a %U:%G %n' "$1" 2>/dev/null; }
is_writable_by_current_user() { [[ -w "$1" ]]; }

is_virtual_or_noisy_path() {
    local path="$1"
    case "$path" in
        /proc/*|/sys/*|/dev/*|/run/*|/snap/*|/var/lib/docker/*|/var/lib/containers/*|/var/cache/*|/usr/share/doc/*|/usr/share/man/*|/usr/lib/*|/lib/*)
            return 0 ;;
    esac
    if [[ -n "${TRIAGE_EXTRA_EXCLUDES:-}" ]]; then
        local item
        IFS="," read -r -a extra_excludes <<< "$TRIAGE_EXTRA_EXCLUDES"
        for item in "${extra_excludes[@]}"; do
            [[ -n "$item" && "$path" == "$item"* ]] && return 0
        done
    fi
    return 1
}

safe_find_roots() {
    local roots=()
    [[ -n "${HOME:-}" && -d "${HOME:-}" ]] && roots+=("$HOME")
    [[ -d /etc ]] && roots+=("/etc")
    [[ -d /opt ]] && roots+=("/opt")
    [[ -d /srv ]] && roots+=("/srv")
    [[ -d /var/www ]] && roots+=("/var/www")
    [[ -d /usr/local ]] && roots+=("/usr/local")
    [[ -d /tmp ]] && roots+=("/tmp")
    [[ -d /var/tmp ]] && roots+=("/var/tmp")
    printf "%s\n" "${roots[@]}"
}

mask_value() {
    local value="$1"
    local len=${#value}
    if (( len <= 6 )); then echo "***"; else echo "${value:0:3}***${value: -3}"; fi
}

lookup_gtfo_suid()       { grep -E "^${1}$" "$DATA_DIR/gtfo_suid.txt" 2>/dev/null || true; }
lookup_gtfo_sudo()       { grep -E "^${1}$" "$DATA_DIR/gtfo_sudo.txt" 2>/dev/null || true; }
is_critical_capability() { grep -E "^${1}$" "$DATA_DIR/critical_capabilities.txt" 2>/dev/null || true; }

lookup_kernel_hint() {
    awk -F '\t' -v k="$1" '$1 != "" && index(k, $1) == 1 { print $0 }' \
        "$DATA_DIR/kernel_hints.tsv" 2>/dev/null
}

lookup_service_hint() {
    awk -F '\t' -v s="$1" 'tolower($1) == tolower(s) { print $0 }' \
        "$DATA_DIR/service_hints.tsv" 2>/dev/null
}

read_file_if_readable() { local f="$1"; [[ -r "$f" ]] && cat "$f" 2>/dev/null; }

is_sensitive_filename() {
    local path="${1,,}"
    [[ "$path" =~ (^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|shadow|\.bash_history|\.zsh_history)$ ]] || \
    [[ "$path" =~ \.(bak|backup|old|orig|swp|save|pem|key|p12|pfx|kdbx|sql|sqlite|db)$ ]] || \
    [[ "$path" =~ (secret|credential|password|passwd|token|api[_-]?key|config|mail|email|env) ]]
}

extract_service_exec_paths() {
    local service_file="$1"
    grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost|Reload|Stop)=' "$service_file" 2>/dev/null | \
        sed -E 's/^[^=]+=//' | \
        awk '{print $1}' | \
        sed 's/^-//'
}
