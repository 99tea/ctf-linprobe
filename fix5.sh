#!/usr/bin/env bash
# fix5.sh - conserta shebang + header em todos os .sh do ctf-linprobe
# Usa POSIX sh puro (funciona em bash, dash, zsh, ksh)
set -e

ROOT="$HOME/Desktop/Tools/ctf-linprobe"
cd "$ROOT" || { echo "ERRO: $ROOT não existe"; exit 1; }

echo "[i] raiz: $ROOT"

# 1. limpa lixo
rm -f fix.sh fix2.sh fix3.sh fix4.sh boot.sh boot2.sh 2>/dev/null || true
rm -rf .backup* 2>/dev/null || true
echo "[+] lixo removido"

# 2. para cada .sh, reescreve com shebang na linha 1
for f in triage.sh triage-fast.sh lib/common.sh modules/*.sh; do
    [ -f "$f" ] || continue

    # extrai shebang (primeira linha com #!)
    shebang=$(grep -m1 '^#!' "$f" 2>/dev/null || true)
    if [ -z "$shebang" ]; then
        shebang='#!/usr/bin/env bash'
        echo "[!] $f sem shebang, usando padrão"
    fi

    # extrai corpo: tudo, exceto shebang e header antigo
    # header antigo: linhas começando com "# ctf-linprobe - https://github.com/99tea/ctf-linprobe"
    # e as 2-3 linhas seguintes de comentário/branco
    awk -v shebang="$shebang" '
        BEGIN { skipping_header = 0; header_count = 0 }
        # pula shebang (vai ser recolocado)
        $0 == shebang { next }
        # detecta início do header antigo
        /^# ctf-linprobe - https:\/\/github\.com\/99tea\/ctf-linprobe$/ {
            skipping_header = 1
            header_count = 0
            next
        }
        # dentro do header antigo: pula até 3 linhas de comentário/branco
        skipping_header && /^#/ { header_count++; if (header_count <= 2) next }
        skipping_header && /^$/ { header_count++; if (header_count <= 2) next }
        # fim do header antigo
        { skipping_header = 0 }
        { print }
    ' "$f" > "$f.body.tmp"

    # monta: shebang + header novo + corpo
    {
        printf '%s\n' "$shebang"
        printf '\n'
        printf '# ctf-linprobe - https://github.com/99tea/ctf-linprobe\n'
        printf '# CTF PrivEsc Triage (offline-first, sem exploração)\n'
        printf '\n'
        cat "$f.body.tmp"
    } > "$f.new.tmp"

    mv "$f.new.tmp" "$f"
    rm -f "$f.body.tmp"
    chmod 755 "$f"
done

echo "[+] shebangs + headers corrigidos"

# 3. valida
echo
echo "========== HEAD triage.sh =========="
head -6 triage.sh
echo
echo "========== VALIDACAO =========="
fail=0
for f in triage.sh triage-fast.sh lib/common.sh modules/*.sh; do
    if bash -n "$f" 2>/dev/null; then
        echo "OK   $f"
    else
        echo "FAIL $f"
        fail=1
    fi
done

if [ "$fail" -eq 0 ]; then
    echo
    echo "[+] TUDO OK. Teste agora:"
    echo "    bash ./triage.sh --list"
    echo "    ./triage.sh --list"
else
    echo
    echo "[!] Algum script falhou no bash -n"
    exit 1
fi
EOF_FIX5

echo "[+] fix5.sh criado em ~/Desktop/fix5.sh"
echo "[i] Rodando agora com bash..."
echo
