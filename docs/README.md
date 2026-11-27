# CTF PrivEsc Triage

Ferramenta Bash modular para enumeração e triagem de escalação de privilégios em Linux.
Feita para CTFs, labs e hosts restritos. **Offline-first**, **sem exploração**, **baixo ruído**.

## Requisitos

- `bash`, `coreutils`, `findutils`, `grep`, `sed`, `awk`
- Opcionais: `procps` (ps), `iproute2` (ss, ip), `libcap2-bin` (getcap), `systemd`
- Recomendado: `timeout` (coreutils)

Funciona em: Debian/Ubuntu/Kali, RHEL/Fedora, Arch, Alpine (com `bash` instalado).

## Instalação

    chmod +x triage.sh triage-fast.sh modules/*.sh

## Uso rápido

    ./triage-fast.sh --all          # wrapper com defaults seguros (recomendado)
    ./triage.sh --all               # orquestrador puro
    ./triage.sh --list              # lista módulos
    ./triage.sh --module 02         # módulo específico
    ./triage.sh --module 01,03,08   # vários módulos

## Módulos

| # | Nome | Foco |
|---|------|------|
| 01 | files_secrets | arquivos com nomes sensíveis, `.bash_history`, `.env`, `.pem` |
| 02 | permissions | `sudo -l`, SUID/SGID, capabilities |
| 03 | writable_paths | PATH gravável, arquivos graváveis, world-writable |
| 04 | scheduled_services | cron, systemd timers, ExecStart gravável |
| 05 | processes_services | argumentos sensíveis, root em `/tmp` |
| 06 | users_auth | UID 0, grupos privilegiados, sudoers, SSH, PAM |
| 07 | kernel_os | versão, ASLR, ptrace_scope, hints de CVE (local) |
| 08 | network_sockets | `ss -lntup`, sockets Unix (docker.sock, etc.) |
| 09 | containers_mounts | `/.dockerenv`, cgroup, mounts suspeitos |
| 10 | environment_hooks | `LD_PRELOAD`, `BASH_ENV`, PATH gravável, `.bashrc` |

## Marcadores

- `[+]` achado potencialmente acionável
- `[!]` alerta/contexto relevante (requer validação)
- `[i]` informação operacional
- `[-]` nenhum achado dentro dos limites

## Ajustes

    ./triage.sh --all --timeout 45 --max-results 40 --depth 3
    TRIAGE_EXTRA_EXCLUDES="/mnt,/media,/backup" ./triage.sh --all
    MODULE_TIMEOUT=60 SEARCH_DEPTH=4 ./triage.sh --all

Variáveis de ambiente:

| Variável | Default | Efeito |
|---|---|---|
| `MODULE_TIMEOUT` | 25 | segundos por módulo |
| `MAX_RESULTS` | 80 | máximo por categoria |
| `SEARCH_DEPTH` | 5 | profundidade do `find` |
| `TRIAGE_QUIET` | 0 | silencia `[i]` |
| `TRIAGE_EXTRA_EXCLUDES` | - | CSV de paths a ignorar |

## Bases locais

`data/*.txt` e `data/*.tsv` são editáveis sem tocar em código:

- `gtfo_suid.txt` / `gtfo_sudo.txt` — binários GTFOBins (um por linha)
- `critical_capabilities.txt` — capabilities críticas
- `kernel_hints.tsv` — `prefixo<TAB>CVE<TAB>obs`
- `service_hints.tsv` — `serviço<TAB>ref<TAB>obs`

## Boas práticas

- Execute primeiro **sem privilégios**.
- Revise `[+]` **antes** de ampliar buscas.
- Use `--module NN` para investigar uma hipótese.
- Reduza `--depth` em hosts lentos (NFS, VM fraca).
- **Versões de kernel/serviços não são vulnerabilidade confirmada** (backports existem).
- A ferramenta apenas **enumera e correlaciona indícios**. A cadeia é sua: **usuário → permissão → processo → arquivo → serviço**.

## Aviso

Uso **autorizado apenas** em sistemas próprios, laboratórios ou CTFs. Enumeração não autorizada pode violar leis locais.
