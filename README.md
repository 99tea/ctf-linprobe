# ctf-linprobe

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Bash](https://img.shields.io/badge/Bash-4.0%2B-4EAA25?logo=gnu-bash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/Platform-Linux-informational?logo=linux&logoColor=white)](https://www.kernel.org/)
[![Offline-first](https://img.shields.io/badge/Offline--first-yes-success)](https://github.com/99tea/ctf-linprobe)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/99tea/ctf-linprobe/pulls)

**CTF PrivEsc Triage** — ferramenta Bash modular para enumeração e triagem de escalação de privilégios em Linux.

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
git clone https://github.com/99tea/ctf-linprobe.git
cd ctf-linprobe
chmod +x triage.sh triage-fast.sh modules/*.sh
./triage-fast.sh --all
