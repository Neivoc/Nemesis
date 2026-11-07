#!/usr/bin/env bash
# ============================================================
# scope.sh — control de alcance por DOMINIO / SUBDOMINIO
# ------------------------------------------------------------
# scope.txt lista dominios/hosts autorizados. Entra el dominio y
# CUALQUIER subdominio suyo. Ejemplo: 'miempresa.local' autoriza
# 'api.miempresa.local', 'app.miempresa.local', etc.
#
# Doble función:
#   1) Validar el target antes de tocarlo.
#   2) FILTRAR hosts descubiertos para NUNCA tocar terceros
#      (APIs externas, CDNs, etc.). Escanear a un tercero sin
#      autorización es ilegal, aunque tu app lo invoque.
#
# Uso:
#   scope.sh check <host>   -> exit 0 si está en scope, 1 si no
#   scope.sh filter         -> lee hosts por stdin, emite solo los en scope
# ============================================================
set -euo pipefail

SCOPE_FILE="${SCOPE_FILE:-scope.txt}"

_entries() { grep -vE '^[[:space:]]*(#|$)' "$SCOPE_FILE" | sed 's/[[:space:]]//g'; }

# Separa host y puerto de un valor que puede traer esquema/ruta/puerto.
# Devuelve "host puerto" (puerto vacío si no lo hay). Puertos permitidos, no se restringe.
_split() {
  local x="${1,,}"
  x="${x#http://}"; x="${x#https://}"
  x="${x%%/*}"               # quita ruta
  local host port
  if [[ "$x" == *:* ]]; then host="${x%%:*}"; port="${x##*:}"; else host="$x"; port=""; fi
  host="${host%.}"           # quita punto final
  printf '%s %s' "$host" "$port"
}

# Solo host (para mensajes/comparación).
_norm() { local h p; read -r h p < <(_split "$1"); printf '%s' "$h"; }

# Representación host[:puerto] para mostrar.
_show() { local h p; read -r h p < <(_split "$1"); [[ -n "$p" ]] && printf '%s:%s' "$h" "$p" || printf '%s' "$h"; }

in_scope() {
  local host port e eh ep
  read -r host port < <(_split "$1")
  [[ -z "$host" ]] && return 1
  while IFS= read -r e; do
    [[ -z "$e" ]] && continue
    read -r eh ep < <(_split "$e")
    # Coincidencia por dominio o subdominio.
    if [[ "$host" == "$eh" || "$host" == *".$eh" ]]; then
      # Si la entrada FIJA un puerto, debe coincidir; si no, cualquier puerto vale.
      if [[ -z "$ep" || "$ep" == "$port" ]]; then
        return 0
      fi
    fi
  done < <(_entries)
  return 1
}

case "${1:-}" in
  check)
    host="${2:?uso: scope.sh check <host>}"
    if in_scope "$host"; then
      echo "in-scope: $(_show "$host")"
    else
      echo "::error::OUT-OF-SCOPE: $host (no casa con ningún dominio de $SCOPE_FILE)" >&2
      exit 1
    fi
    ;;
  filter)
    while IFS= read -r h; do
      [[ -z "$h" ]] && continue
      if in_scope "$h"; then
        echo "$h"
      else
        echo "descartado (fuera de scope): $h" >&2
      fi
    done
    ;;
  target)
    # Imprime el valor de la directiva '#@ target:' (la URL a pentestear).
    grep -E '^#@[[:space:]]*target:' "$SCOPE_FILE" | head -1 \
      | sed -E 's/^#@[[:space:]]*target:[[:space:]]*//'
    ;;
  directives)
    # Imprime las directivas en texto libre (líneas '#@' salvo target).
    grep -E '^#@' "$SCOPE_FILE" | grep -vE '^#@[[:space:]]*target:' \
      | sed -E 's/^#@[[:space:]]?//'
    ;;
  *)
    echo "uso: scope.sh {check <host> | filter | target | directives}" >&2
    exit 2
    ;;
esac
