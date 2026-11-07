#!/usr/bin/env bash
# ============================================================
# js-mine.sh <base_url> — minería de bundles JavaScript
# ------------------------------------------------------------
# Activo NO destructivo: descarga assets JS públicos y extrae la SEÑAL
# (secretos, endpoints, claves hardcodeadas) para que la faceta 'secretos'
# la razone. No se le pasa el bundle minificado entero a la IA (serían
# megas = demasiados tokens): se le pasa lo extraído y acotado.
#
# Escribe out/secrets.txt. Usa SCAN_AUTH_HEADER si está definido.
# ============================================================
set -uo pipefail

URL="${1:?uso: js-mine.sh <base_url>}"
OUT_DIR="${OUT_DIR:-out}"
JS_DIR="$OUT_DIR/js"
mkdir -p "$JS_DIR"
AUTH="${SCAN_AUTH_HEADER:-}"

# 1) Descubrir URLs .js con katana (crawl + JS parsing)
HDRS=(); [ -n "$AUTH" ] && HDRS=(-H "$AUTH")
katana -u "$URL" -jc -silent "${HDRS[@]}" 2>/dev/null \
  | grep -iE '\.js(\?|$)' | sort -u > "$JS_DIR/js-urls.txt" || true

# 2) Descargar cada bundle
while IFS= read -r u; do
  [ -z "$u" ] && continue
  fn="$JS_DIR/$(printf '%s' "$u" | md5sum | cut -c1-12).js"
  curl -skL --max-time 20 ${AUTH:+-H "$AUTH"} "$u" -o "$fn" 2>/dev/null || true
done < "$JS_DIR/js-urls.txt"

# 3) Extraer señal (acotada para no inflar tokens)
{
  echo "# Minería de bundles JS para $URL"
  echo
  echo "## URLs JS encontradas"
  cat "$JS_DIR/js-urls.txt" 2>/dev/null || echo "(ninguna)"
  echo
  echo "## Secretos detectados por trufflehog (verificado=true = clave viva)"
  trufflehog filesystem "$JS_DIR" --no-update --json 2>/dev/null \
    | jq -r '"- [\(.DetectorName)] verificado=\(.Verified): \(.Raw[0:60])"' 2>/dev/null \
    | sort -u | head -n 100 \
    || echo "(sin hallazgos o trufflehog no disponible)"
  echo
  echo "## Endpoints / rutas internas referenciadas en los JS (regex, top 200)"
  grep -rhoE '"(https?://[^"]+|/[a-zA-Z0-9_./-]{3,})"' "$JS_DIR" 2>/dev/null \
    | sort -u | head -n 200
  echo
  echo "## Posibles claves/tokens hardcodeados (regex, top 100)"
  grep -rhoiE '(api[_-]?key|secret|token|passwd|password|aws_access_key_id|bearer)["'\'' :=]+[A-Za-z0-9/_+-]{8,}' "$JS_DIR" 2>/dev/null \
    | sort -u | head -n 100
} > "$OUT_DIR/secrets.txt"

echo "[js-mine] evidencia en $OUT_DIR/secrets.txt" >&2
