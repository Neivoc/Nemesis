#!/usr/bin/env bash
# ============================================================
# scope.sh — alcance a partir de un ENCARGO EN TEXTO PLANO
# ------------------------------------------------------------
# scope.txt se escribe como si le hablaras al pentester. Ejemplo:
#
#     Haz un pentest a https://www.ejemplo.com
#     No hagas análisis TLS ni evaluación de cabeceras.
#     No toques el subdominio admin.ejemplo.com.
#     Prioriza inyección y lógica de negocio.
#
# De ese texto, scope.sh deduce EN CÓDIGO (lo único que no se interpreta a ojo):
#   - HOST AUTORIZADO: el dominio de la URL del objetivo (muro duro + subdominios).
#   - EXCLUSIONES DURAS: hosts tras "no toques / omite / excluye ...", y líneas '!host'.
# Todo lo demás es tu encargo, que se le pasa tal cual al agente como directivas.
#
# Sigue siendo compatible con el formato antiguo ('#@ directiva' + línea de dominio).
#
# Uso:
#   scope.sh check <host>   -> exit 0 si en scope, 1 si no (o excluido)
#   scope.sh filter         -> lee hosts por stdin, emite solo los en scope
#   scope.sh target         -> URL del objetivo
#   scope.sh directives     -> el encargo en texto (lo que lee el agente)
# ============================================================
set -uo pipefail

SCOPE_FILE="${SCOPE_FILE:-scope.txt}"

# --- host "pelado" desde una URL o host (sin esquema/ruta/puerto/www) ---
_host_from() {
  local x="${1,,}"
  x="${x#http://}"; x="${x#https://}"
  x="${x%%/*}"; x="${x%%:*}"; x="${x%.}"
  printf '%s' "$x"
}
_reg_domain() { local h; h="$(_host_from "$1")"; printf '%s' "${h#www.}"; }

# --- IPv4 a entero y pertenencia a un CIDR (para allowlists por rango) ---
_ip2int() {
  local a b c d IFS=.
  read -r a b c d <<EOF
$1
EOF
  printf '%s' "$(( (a<<24) + (b<<16) + (c<<8) + d ))"
}
# _ip_in_cidr <ip> <a.b.c.d/n> -> 0 si la IP cae dentro del rango
_ip_in_cidr() {
  local ip="$1" cidr="$2" net bits ii ni mask
  [[ "$cidr" == */* ]] || return 1
  net="${cidr%/*}"; bits="${cidr#*/}"
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  [[ "$net" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  [[ "$bits" =~ ^[0-9]+$ ]] || return 1
  (( bits > 32 )) && return 1
  ii="$(_ip2int "$ip")"; ni="$(_ip2int "$net")"
  (( bits == 0 )) && return 0
  mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
  (( (ii & mask) == (ni & mask) ))
}

# ¿La línea (trim) es una REGLA de host (un solo token con punto, opcional '!')
# y no una frase? Sirve para separar reglas de scope del texto en prosa.
_is_host_rule() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"
  [[ -z "$s" ]] && return 1
  [[ "$s" == *[[:space:]]* ]] && return 1
  [[ "$s" =~ ^!?[A-Za-z0-9][A-Za-z0-9.*_-]*(:[0-9]+)?$ ]] && [[ "$s" == *.* ]]
}

# --- EL ENCARGO (prosa): líneas humanas, sin comentarios estructurales ni reglas de host ---
_brief() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    if [[ "$line" =~ ^[[:space:]]*#@ ]]; then           # formato viejo: '#@ directiva'
      line="${line#*#@}"; printf '%s\n' "${line# }"; continue
    fi
    [[ "$line" =~ ^[[:space:]]*# ]] && continue          # comentario estructural
    _is_host_rule "$line" && continue                    # regla de host, no prosa
    printf '%s\n' "$line"
  done < "$SCOPE_FILE"
}

# Reglas de host sueltas (formato viejo o '!host'), ya trim.
_host_rules() {
  local line s
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*#@ ]] && continue
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    if _is_host_rule "$line"; then
      s="${line#"${line%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"
      printf '%s\n' "$s"
    fi
  done < "$SCOPE_FILE"
}

# --- ALCANCE POR-ESCANEO (efímero): línea 'alcance:'/'scope:'/'in-scope:' con una
#     LISTA separada por comas/espacios de dominios, IPs, CIDR o '*.dominio'. Vive en el
#     ENCARGO (no en el repo): así se indica el alcance de cada proyecto sin cocer nada.
#     Ej: 'alcance: a.com, *.b.com, 10.0.0.0/24'
_scan_scope() {
  grep -iE '^[[:space:]]*(alcance|scope|in-scope)[[:space:]]*:' "$SCOPE_FILE" 2>/dev/null \
    | sed -E 's/^[[:space:]]*(alcance|scope|in-scope)[[:space:]]*://I' \
    | tr ',' ' ' | tr -s '[:space:]' '\n' \
    | while IFS= read -r tok; do [[ -n "$tok" ]] && printf '%s\n' "$tok"; done
}

# --- ¿el host casa con una entrada permitida? (dominio+subdominios, IP, CIDR o '*.dom') ---
_match_allow() {
  local host="$1" entry="$2" eh
  if [[ "$entry" == */* && "$entry" =~ ^[0-9.]+/[0-9]+$ ]]; then
    _ip_in_cidr "$host" "$entry"; return $?
  fi
  entry="${entry#\*.}"                              # '*.b.com' -> 'b.com'
  eh="$(_host_from "$entry")"
  [[ -n "$eh" && ( "$host" == "$eh" || "$host" == *".$eh" ) ]]
}

# --- URL del objetivo: una línea 'target:'/'objetivo:' que CONTENGA una URL, o la
#     primera URL del texto. (Una línea 'OBJETIVO:' en prosa sin URL NO cuenta.) ---
_target_url() {
  local u
  u="$(_brief | grep -iE '^[[:space:]]*(target|objetivo)[[:space:]]*:.*https?://' | head -1 \
        | grep -oiE 'https?://[^[:space:]]+' | head -1 || true)"
  [[ -z "$u" ]] && u="$(_brief | grep -oiE 'https?://[^[:space:]]+' | head -1 || true)"
  [[ -z "$u" ]] && u="$(_host_rules | grep -v '^!' | head -1 || true)"
  printf '%s' "$u"
}

# --- Hosts PERMITIDOS: target + reglas 'allow' sueltas + alcance: por-escaneo ---
# Se emiten EN CRUDO (dominio/IP/CIDR/'*.dom'); _match_allow normaliza al comparar.
_allow_hosts() {
  local t h; t="$(_target_url)"
  [[ -n "$t" ]] && { _reg_domain "$t"; echo; }
  _host_rules | grep -v '^!' | while IFS= read -r h; do [[ -n "$h" ]] && { _reg_domain "$h"; echo; }; done
  _scan_scope
}

# --- ALLOWLIST GLOBAL de activos autorizados (muro duro, INDEPENDIENTE del encargo) ---
# Garantiza en CÓDIGO que solo se tocan activos pre-aprobados, aunque alguien mande un
# brief (o pushee scope.txt) apuntando a otro host. Fuentes:
#   - variable SCOPE_ALLOWLIST (hosts/IPs separados por espacio), y/o
#   - fichero allowlist.txt (una entrada por línea; '#' = comentario).
# Si NO hay ninguna entrada en ninguna fuente, la allowlist global NO aplica
# (comportamiento anterior: lo autorizado lo define el encargo).
_global_allow() {
  [ -n "${SCOPE_ALLOWLIST:-}" ] && printf '%s\n' ${SCOPE_ALLOWLIST}
  local f="${SCOPE_ALLOWLIST_FILE:-allowlist.txt}"
  [ -f "$f" ] && grep -vE '^[[:space:]]*(#|$)' "$f"
  return 0
}

# --- Hosts EXCLUIDOS (bloqueo duro): '!host' + hosts tras verbos de exclusión en prosa ---
_deny_hosts() {
  _host_rules | grep '^!' | sed 's/^!//' || true
  _brief | grep -iE 'no[[:space:]]+toques|no[[:space:]]+ataques|omit|exclu|no[[:space:]]+incluyas|fuera[[:space:]]+de[[:space:]]+alcance' \
    | grep -oiE '[a-z0-9][a-z0-9.-]*\.[a-z]{2,}' || true
}

in_scope() {
  local host port e eh ep
  read -r host port < <(
    x="${1,,}"; x="${x#http://}"; x="${x#https://}"; x="${x%%/*}"
    if [[ "$x" == *:* ]]; then printf '%s %s' "${x%%:*}" "${x##*:}"; else printf '%s ' "$x"; fi
  )
  host="${host%.}"
  [[ -z "$host" ]] && return 1

  # 0) ALLOWLIST GLOBAL (si está definida): el host DEBE pertenecer a un activo
  #    autorizado, además de casar con el encargo. Muro de activos: bloquea apuntar
  #    a un host no pre-aprobado aunque el brief lo pida. Vacía => no aplica.
  local ga has_ga=0 inga=0 gatrim
  while IFS= read -r ga || [[ -n "$ga" ]]; do
    gatrim="${ga#"${ga%%[![:space:]]*}"}"; gatrim="${gatrim%"${gatrim##*[![:space:]]}"}"
    [[ -z "$gatrim" ]] && continue
    has_ga=1
    if [[ "$gatrim" == */* && "$gatrim" =~ ^[0-9.]+/[0-9]+$ ]]; then
      # Entrada CIDR: cubre un rango de IPs en una sola línea.
      _ip_in_cidr "$host" "$gatrim" && inga=1
    else
      # Host o dominio: cubre el host y TODOS sus subdominios.
      eh="$(_host_from "$gatrim")"
      [[ -n "$eh" && ( "$host" == "$eh" || "$host" == *".$eh" ) ]] && inga=1
    fi
  done < <(_global_allow)
  if [[ "$has_ga" -eq 1 && "$inga" -eq 0 ]]; then return 1; fi

  # 1) EXCLUSIONES primero (gana el bloqueo).
  while IFS= read -r e || [[ -n "$e" ]]; do
    [[ -z "$e" ]] && continue
    eh="$(_host_from "$e")"
    [[ "$host" == "$eh" || "$host" == *".$eh" ]] && return 1
  done < <(_deny_hosts)

  # 2) PERMITIDOS (target + reglas allow + alcance: por-escaneo; dominio/subdominios, IP o CIDR).
  while IFS= read -r e || [[ -n "$e" ]]; do
    [[ -z "$e" ]] && continue
    _match_allow "$host" "$e" && return 0
  done < <(_allow_hosts)
  return 1
}

_show() { local h; h="$(_host_from "$1")"; printf '%s' "$h"; }

case "${1:-}" in
  check)
    host="${2:?uso: scope.sh check <host>}"
    if in_scope "$host"; then
      echo "in-scope: $(_show "$host")"
    else
      echo "::error::OUT-OF-SCOPE: $host (no autorizado/excluido en $SCOPE_FILE, o fuera de la allowlist de activos allowlist.txt)" >&2
      exit 1
    fi
    ;;
  filter)
    while IFS= read -r h; do
      [[ -z "$h" ]] && continue
      if in_scope "$h"; then echo "$h"; else echo "descartado (fuera de scope): $h" >&2; fi
    done
    ;;
  target)     _target_url; echo ;;
  directives) _brief ;;
  allow)      _allow_hosts ;;   # util para depurar
  deny)       _deny_hosts ;;    # util para depurar
  *)
    echo "uso: scope.sh {check <host> | filter | target | directives | allow | deny}" >&2
    exit 2
    ;;
esac
