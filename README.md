# ctf-linprobe

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Bash](https://img.shields.io/badge/Bash-4.0%2B-4EAA25?logo=gnu-bash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/Platform-Linux-informational?logo=linux&logoColor=white)](https://www.kernel.org/)
[![Offline-first](https://img.shields.io/badge/Offline--first-yes-success)](https://github.com/99tea/ctf-linprobe)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/99tea/ctf-linprobe/pulls)

**CTF Linprobe Triage** — modular Bash tool for Linux privilege escalation enumeration and triage.

Built for **CTFs, labs, and restricted hosts**. Offline-first, low noise, no automated exploitation. Each module is isolated, has its own timeout, and can fail without interrupting the rest.

---

## 📑 Table of Contents

- [Why use it](#-why-use-it)
- [Quick start](#-quick-start)
- [Modules](#-modules)
- [Output markers](#-output-markers)
- [Detailed usage](#-detailed-usage)
- [Environment variables](#-environment-variables)
- [Local datasets](#-local-datasets)
- [Project structure](#-project-structure)
- [Requirements](#-requirements)
- [Best practices](#-best-practices)
- [Legal disclaimer](#️-legal-disclaimer)
- [License](#-license)

---

## 🎯 Why use it

- **Offline-first**: local datasets under `data/` (GTFOBins, capabilities, kernel/service hints). No internet or API dependency.
- **Isolated modules**: each runs in a subshell with `timeout` — slow NFS, hung `/proc`, or blocked commands do not crash the triage.
- **Low noise**: skips `/proc`, `/sys`, `/dev`, caches, `site-packages`, `node_modules`, `exploitdb`, `wordlists`. Limits search depth and result counts.
- **Masked secrets**: sensitive values appear as `abc***xyz` or `***REDACTED***`. Never dumps full contents.
- **No exploitation**: only **enumerates and correlates leads**. Does not download, execute, or suggest payloads.
- **Standardized output**: `[+]` actionable, `[!]` alert, `[i]` info, `[-]` nothing found.

---

## 🚀 Quick start

```bash
git clone [https://github.com/99tea/ctf-linprobe.git](https://github.com/99tea/ctf-linprobe.git)
cd ctf-linprobe
chmod +x triage.sh triage-fast.sh modules/*.sh
./triage-fast.sh --all

```

> `triage-fast.sh` is a wrapper with safe defaults (`MODULE_TIMEOUT=45`, `SEARCH_DEPTH=3`, container exclusions). For the pure orchestrator, use `./triage.sh`.

---

## 🧩 Modules

| # | Name | Focus |
| --- | --- | --- |
| `01` | `files_secrets` | Files with sensitive names (`.env`, `id_rsa`, `.pem`, `.bak`, `.bash_history`), grep for `password=`/`token=` with redaction |
| `02` | `permissions` | `sudo -l`, SUID/SGID, `getcap -r /`, lookups in `gtfo_sudo.txt`/`gtfo_suid.txt` |
| `03` | `writable_paths` | Writable `PATH`, writable sensitive files, world-writable without sticky bit (grouped by root) |
| `04` | `scheduled_services` | `crontab`, `/etc/cron.d`, systemd units with writable `ExecStart` |
| `05` | `processes_services` | `ps auxww` with `password=`, `token=`, `--config`, `.env`; root running from `/tmp`, `/home` |
| `06` | `users_auth` | UID 0, privileged groups (`sudo`, `docker`, `lxd`, `disk`, `shadow`, ...), sudoers, SSH, PAM |
| `07` | `kernel_os` | `uname -r`, ASLR, `ptrace_scope`, virtualization modules, hints by kernel prefix |
| `08` | `network_sockets` | `ss -lntup` (or `netstat`), Unix sockets (`docker.sock`, `mysql.sock`, `redis.sock`), routes |
| `09` | `containers_mounts` | `/.dockerenv`, `/proc/1/cgroup`, runtime sockets, suspicious mounts, `systemd-detect-virt` |
| `10` | `environment_hooks` | `PATH`, `LD_PRELOAD`, `BASH_ENV`, shell hooks, world-writable `$HOME` detection |

---

## 🏷️ Output markers

| Marker | Meaning |
| --- | --- |
| `[+]` | Potentially actionable finding — review first |
| `[!]` | Alert / relevant context — requires validation |
| `[i]` | Operational info |
| `[-]` | Nothing found within configured limits |

---

## 🛠️ Detailed usage

### Run all modules

```bash
./triage-fast.sh --all
./triage.sh --all

```

### Run specific modules

```bash
./triage.sh --module 02                 # permissions only
./triage.sh --module 01,03,08           # files + writable + network
./triage.sh --list                      # list the 10 modules

```

### Adjust timeout, depth, and results

```bash
./triage.sh --all --timeout 45 --max-results 40 --depth 3

```

### Exclude additional paths (NFS, slow mounts)

```bash
TRIAGE_EXTRA_EXCLUDES="/mnt,/media,/backup,/net" ./triage.sh --all

```

### Available flags

| Flag | Effect |
| --- | --- |
| `--all` | Runs all 10 modules |
| `--module LIST` | Runs specific modules (e.g., `01,02,08`) |
| `--list` | Lists modules and exits |
| `--timeout N` | Per-module timeout (seconds, default `25`) |
| `--max-results N` | Max items per category (default `80`) |
| `--depth N` | Max `find` depth (default `5`) |
| `--online` | Allows optional online lookups (never required) |
| `--quiet` | Suppresses `[i]` messages |
| `--help`, `-h` | Help |

---

## 🌱 Environment variables

| Variable | Default | Effect |
| --- | --- | --- |
| `MODULE_TIMEOUT` | `25` | Seconds per module |
| `MAX_RESULTS` | `80` | Max per category |
| `SEARCH_DEPTH` | `5` | `find` depth |
| `TRIAGE_QUIET` | `0` | Suppresses `[i]` |
| `TRIAGE_EXTRA_EXCLUDES` | — | CSV of paths to ignore (e.g., `/mnt,/media`) |

---

## 📚 Local datasets

Editable without touching code:

| File | Format | Usage |
| --- | --- | --- |
| `data/gtfo_suid.txt` | one binary per line | SUID/SGID lookup in module 02 |
| `data/gtfo_sudo.txt` | one binary per line | `sudo` lookup in module 02 |
| `data/critical_capabilities.txt` | one capability per line | Flags critical capabilities |
| `data/kernel_hints.tsv` | `prefix<TAB>CVE<TAB>note` | Kernel prefix match (module 07) |
| `data/service_hints.tsv` | `service<TAB>reference<TAB>note` | Active service correlation (module 05) |

> ⚠️ Kernel matching is heuristic by prefix. Distributions apply backported patches — version `5.13.0` in `uname` does not guarantee a vulnerability.

---

## 📂 Project structure

```text
ctf-linprobe/
├── README.md
├── LICENSE
├── .gitignore
├── triage.sh                 # orchestrator
├── triage-fast.sh            # wrapper with safe defaults
├── lib/
│   └── common.sh             # helpers, colors, lookups, masking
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

## 📦 Requirements

| Category | Packages (Debian/Ubuntu/Kali) | Commands |
| --- | --- | --- |
| **Core** | `bash` `coreutils` `findutils` `grep` `sed` `gawk` | — |
| **Processes** | `procps` | `ps` |
| **Network** | `iproute2` | `ss`, `ip` |
| **Capabilities** | `libcap2-bin` | `getcap` |
| **Systemd** | `systemd` | `systemctl`, `systemd-detect-virt` |
| **Timeout** | `coreutils` | `timeout` |

Works on Debian/Ubuntu/Kali, RHEL/Fedora, Arch, and Alpine (with `bash` installed).

---

## ✅ Best practices

* Run unprivileged first — the tool is designed to run as a standard user.
* Review `[+]` findings before widening searches.
* Use `--module NN` to investigate a specific hypothesis.
* Lower `--depth` on slow hosts (NFS, weak VMs).
* Increase `--timeout` only when needed.
* Kernel/service versions are not confirmed vulnerabilities — backports exist.
* Manually validate ownership, permissions, and context.
* The tool enumerates and correlates leads. The chain is yours: `user → permission → process → file → service`.

---

## ⚠️ Legal disclaimer

Authorized use only on systems you own, labs, or CTFs. Unauthorized enumeration may violate local laws and terms of service. The author is not responsible for misuse.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for the full text.

```

```
