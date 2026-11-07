#!/usr/bin/env bash
# ============================================================
# score.sh <report.md> <expected.txt> — mide la detección del agente.
# ------------------------------------------------------------
# expected.txt: una regex (case-insensitive) por línea con la categoría
# que esperamos ver reflejada en el informe. Líneas # y vacías se ignoran.
#
# Score = categorías detectadas / total. Si BENCH_MIN está definido y el
# score queda por debajo, sale con error (para usarlo como gate en CI).
# ============================================================
set -euo pipefail

REPORT="${1:?uso: score.sh <report.md> <expected.txt>}"
EXPECTED="${2:?uso: score.sh <report.md> <expected.txt>}"

[[ -s "$REPORT" ]] || { echo "::error::report vacío: $REPORT"; exit 1; }

total=0; hit=0; miss=()
while IFS= read -r pat; do
  [[ -z "$pat" || "$pat" == \#* ]] && continue
  total=$((total + 1))
  if grep -qiE "$pat" "$REPORT"; then
    hit=$((hit + 1))
    echo "  [OK]   $pat"
  else
    miss+=("$pat")
    echo "  [MISS] $pat"
  fi
done < "$EXPECTED"

pct=0
[[ "$total" -gt 0 ]] && pct=$(( hit * 100 / total ))
echo "----------------------------------------"
echo "Detección: $hit/$total  (score ${pct}%)"
if ((${#miss[@]})); then
  echo "No detectado:"
  printf '  - %s\n' "${miss[@]}"
fi

min="${BENCH_MIN:-0}"
if [[ "$pct" -lt "$min" ]]; then
  echo "::error::score ${pct}% por debajo del mínimo ${min}%"
  exit 1
fi
echo "PASS (mínimo ${min}%)"
