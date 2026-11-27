```markdown
# ctf-linprobe

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Bash](https://img.shields.io/badge/Bash-4.0%2B-4EAA25?logo=gnu-bash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/Platform-Linux-informational?logo=linux&logoColor=white)](https://www.kernel.org/)
[![Offline-first](https://img.shields.io/badge/Offline--first-yes-success)](https://github.com/99tea/ctf-linprobe)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/99tea/ctf-linprobe/pulls)

**CTF Linprobe Triage** — ferramenta Bash modular para enumeração e triagem de escalação de privilégios em Linux.

Feita para **CTFs, labs e hosts restritos**. Offline-first, baixo ruído, sem exploração automática. Cada módulo é isolado, tem timeout próprio e pode falhar sem interromper os demais.

---

## 📑 Índice

- [Por que usar](#-por-que-usar)
- [Quick start](#-quick-start)
- [Módulos](#-módulos)
- [Marcadores de saída](#-marcadores-de-saída)
- [Uso detalhado](#-uso-detalhado)
- [Variáveis de ambiente](#-variáveis-de-ambiente)
- [Bases locais](#-bases-locais)
- [Estrutura do projeto](#-estrutura-do-projeto)
- [Requisitos](#-requisitos)
- [Boas práticas](#-boas-práticas)
- [Aviso legal](#️-aviso-legal)
- [Licença](#-licença)

---

## 🎯 Por que usar

- **Offline-first**: bases locais em `data/` (GTFOBins, capabilities, hints de kernel/serviço). Sem dependência de internet ou API.
- **Módulos isolados**: cada um roda em subshell com `timeout` — NFS lento, `/proc` travado ou comando bloqueado não derrubam a triagem.
- **Baixo ruído**: evita `/proc`, `/sys`, `/dev`, caches, `site-packages`, `node_modules`, `exploitdb`, `wordlists`. Limita profundidade e quantidade de resultados.
- **Segredos mascarados**: valores sensíveis aparecem como `abc***xyz` ou `***REDACTED***`. Nunca despeja conteúdo completo.
- **Sem exploração**: apenas **enumera e correlaciona indícios**. Não baixa, executa ou sugere payloads.
- **Saída padronizada**: `[+]` acionável, `[!]` alerta, `[i]` info, `[-]` nada encontrado.

---

## 🚀 Quick start

```bash
git clone [https://github.com/99tea/ctf-linprobe.git](https://github.com/99tea/ctf-linprobe.git)
cd ctf-linprobe
chmod +x triage.sh triage-fast.sh modules/*.sh
./triage-fast.sh --all

```

> `triage-fast.sh` é um wrapper com defaults seguros (`MODULE_TIMEOUT=45`, `SEARCH_DEPTH=3`, exclusões para containers). Para o orquestrador puro, use `./triage.sh`.

---

## 🧩 Módulos

| # | Nome | Foco |
| --- | --- | --- |
| `01` | `files_secrets` | Arquivos com nomes sensíveis (`.env`, `id_rsa`, `.pem`, `.bak`, `.bash_history`), grep por `password=`/`token=` com redação |
| `02` | `permissions` | `sudo -l`, SUID/SGID, `getcap -r /`, lookups em `gtfo_sudo.txt`/`gtfo_suid.txt` |
| `03` | `writable_paths` | `PATH` gravável, arquivos sensíveis graváveis, world-writable sem sticky bit (agrupado por raiz) |
| `04` | `scheduled_services` | `crontab`, `/etc/cron.d`, units systemd com `ExecStart` gravável |
| `05` | `processes_services` | `ps auxww` com `password=`, `token=`, `--config`, `.env`; root executando de `/tmp`, `/home` |
| `06` | `users_auth` | UID 0, grupos privilegiados (`sudo`, `docker`, `lxd`, `disk`, `shadow`, ...), sudoers, SSH, PAM |
| `07` | `kernel_os` | `uname -r`, ASLR, `ptrace_scope`, módulos de virtualização, hints por prefixo de kernel |
| `08` | `network_sockets` | `ss -lntup` (ou `netstat`), sockets Unix (`docker.sock`, `mysql.sock`, `redis.sock`), rotas |
| `09` | `containers_mounts` | `/.dockerenv`, `/proc/1/cgroup`, sockets de runtime, mounts suspeitos, `systemd-detect-virt` |
| `10` | `environment_hooks` | `PATH`, `LD_PRELOAD`, `BASH_ENV`, hooks de shell, detecção de `$HOME` world-writable |

---

## 🏷️ Marcadores de saída

| Marcador | Significado |
| --- | --- |
| `[+]` | Achado potencialmente acionável — revise primeiro |
| `[!]` | Alerta / contexto relevante — requer validação |
| `[i]` | Informação operacional |
| `[-]` | Nenhum achado dentro dos limites definidos |

---

## 🛠️ Uso detalhado

### Rodar todos os módulos

```bash
./triage-fast.sh --all
./triage.sh --all

```

### Rodar módulos específicos

```bash
./triage.sh --module 02                 # só permissões
./triage.sh --module 01,03,08           # arquivos + graváveis + rede
./triage.sh --list                      # lista os 10 módulos

```

### Ajustar timeout, profundidade e resultados

```bash
./triage.sh --all --timeout 45 --max-results 40 --depth 3

```

### Excluir caminhos adicionais (NFS, mounts lentos)

```bash
TRIAGE_EXTRA_EXCLUDES="/mnt,/media,/backup,/net" ./triage.sh --all

```

### Flags disponíveis

| Flag | Efeito |
| --- | --- |
| `--all` | Executa os 10 módulos |
| `--module LISTA` | Executa módulos específicos (ex: `01,02,08`) |
| `--list` | Lista módulos e sai |
| `--timeout N` | Timeout individual por módulo (segundos, default `25`) |
| `--max-results N` | Máximo de itens por categoria (default `80`) |
| `--depth N` | Profundidade máxima do `find` (default `5`) |
| `--online` | Permite consultas online opcionais (nunca obrigatório) |
| `--quiet` | Remove mensagens `[i]` |
| `--help`, `-h` | Ajuda |

---

## 🌱 Variáveis de ambiente

| Variável | Default | Efeito |
| --- | --- | --- |
| `MODULE_TIMEOUT` | `25` | Segundos por módulo |
| `MAX_RESULTS` | `80` | Máximo por categoria |
| `SEARCH_DEPTH` | `5` | Profundidade do `find` |
| `TRIAGE_QUIET` | `0` | Silencia `[i]` |
| `TRIAGE_EXTRA_EXCLUDES` | — | CSV de paths a ignorar (ex: `/mnt,/media`) |

---

## 📚 Bases locais

Editáveis sem tocar em código:

| Arquivo | Formato | Uso |
| --- | --- | --- |
| `data/gtfo_suid.txt` | um binário por linha | Lookup de SUID/SGID no módulo 02 |
| `data/gtfo_sudo.txt` | um binário por linha | Lookup de `sudo` no módulo 02 |
| `data/critical_capabilities.txt` | uma capability por linha | Marca capabilities críticas |
| `data/kernel_hints.tsv` | `prefixo<TAB>CVE<TAB>observação` | Match por prefixo de kernel (módulo 07) |
| `data/service_hints.tsv` | `serviço<TAB>referência<TAB>observação` | Correlação de serviços ativos (módulo 05) |

> ⚠️ Match de kernel é heurístico por prefixo. Distribuições aplicam patches por backport — versão `5.13.0` no `uname` não garante vulnerabilidade.

---

## 📂 Estrutura do projeto

```text
ctf-linprobe/
├── README.md
├── LICENSE
├── .gitignore
├── triage.sh                 # orquestrador
├── triage-fast.sh            # wrapper com defaults seguros
├── lib/
│   └── common.sh             # helpers, cores, lookups, mascaramento
├── modules/
│   ├── 01_files_secrets.sh
│   ├── 02_permissions.sh
│   ├── 03_writable_paths.sh
│   ├── 04_scheduled_services.sh
│   ├── 05_processes_services.sh
│   ├── 06_users_auth.sh
│   ├── 07_kernel_os.sh
│   ├── 08_network_sockets.sh
│   ├── 09_containers_mounts.sh
│   └── 10_environment_hooks.sh
└── data/
    ├── gtfo_suid.txt
    ├── gtfo_sudo.txt
    ├── critical_capabilities.txt
    ├── kernel_hints.tsv
    ├── service_hints.tsv
    └── cache/
        └── .gitkeep

```

---

## 📦 Requisitos

| Categoria | Pacotes (Debian/Ubuntu/Kali) | Comandos |
| --- | --- | --- |
| **Essencial** | `bash` `coreutils` `findutils` `grep` `sed` `gawk` | — |
| **Processos** | `procps` | `ps` |
| **Rede** | `iproute2` | `ss`, `ip` |
| **Capabilities** | `libcap2-bin` | `getcap` |
| **Systemd** | `systemd` | `systemctl`, `systemd-detect-virt` |
| **Timeout** | `coreutils` | `timeout` |

Funciona em Debian/Ubuntu/Kali, RHEL/Fedora, Arch e Alpine (com `bash` instalado).

---

## ✅ Boas práticas

* Execute primeiro sem privilégios — a ferramenta foi desenhada para rodar como usuário comum.
* Revise `[+]` antes de ampliar buscas.
* Use `--module NN` para investigar uma hipótese específica.
* Reduza `--depth` em hosts lentos (NFS, VM fraca).
* Aumente `--timeout` só quando necessário.
* Versões de kernel/serviços não são vulnerabilidade confirmada — backports existem.
* Valide manualmente ownership, permissões e contexto.
* A ferramenta enumera e correlaciona indícios. A cadeia é sua: `usuário → permissão → processo → arquivo → serviço`.

---

## ⚠️ Aviso legal

Uso autorizado apenas em sistemas próprios, laboratórios ou CTFs. Enumeração não autorizada pode violar leis locais e termos de serviço. O autor não se responsabiliza por uso indevido.

---

## 📄 Licença

Distribuído sob a licença MIT. Veja `LICENSE` para o texto completo.

```

```
