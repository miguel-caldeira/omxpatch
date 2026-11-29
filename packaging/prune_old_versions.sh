#!/usr/bin/env bash
# Mantém só a versão atual: remove releases/<versão antiga>/ e os manuais antigos em docs/build/.
# Uso: packaging/prune_old_versions.sh   (executar sempre que se cria uma nova versão; o histórico git conserva as antigas)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
VER="$(python3 -c "import re;print(re.search(r'__version__ = \"([^\"]+)\"', open('omxpatch/__init__.py').read()).group(1))")"
for d in releases/*/; do
  d="${d%/}"; [ "$(basename "$d")" = "$VER" ] && continue
  echo "remover $d"; git rm -rq --ignore-unmatch "$d" 2>/dev/null || true; rm -rf "$d"
done
for f in docs/build/*; do
  case "$f" in *"$VER"*) ;; *) echo "remover $f"; git rm -q --ignore-unmatch "$f" 2>/dev/null || true; rm -f "$f" ;; esac
done
echo "Versão mantida: $VER"
