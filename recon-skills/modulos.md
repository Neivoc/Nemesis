# Módulos de RECONOCIMIENTO Y ENUMERACIÓN (genérico, reutilizable)

Reconocimiento no es una sola prueba: son varias evaluaciones encadenadas. El objetivo de
este harness NO es explotar, sino **mapear la superficie** y **priorizar** qué activos tienen
más probabilidad de ser vulnerables, para que un pentest posterior ataque primero lo jugoso.

Ejecuta las herramientas SIEMPRE vía `run-tool.sh` (scope + auditoría). El alcance incluye el
dominio objetivo **y todos sus subdominios** (scope.sh lo permite), más lo que diga `alcance:`.

## 1 · Descubrimiento de activos (subdominios)
Enumera subdominios del dominio raíz. PASIVO (no toca el objetivo). Usa **AMBAS fuentes y
combínalas** — no te quedes con una sola: cada una encuentra subdominios que la otra no.
- `subfinder <dominio>` → muchas fuentes pasivas (passive DNS, OTX, etc.). Si no está en la imagen,
  `run-tool.sh` lo **instala bajo demanda** la primera vez — úsalo igualmente, NO lo descartes.
- `crtsh <dominio>` → crt.sh (cert transparency). Parsea y **limpia**:
  `jq -r '.[].name_value' | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | grep -F ".DOMINIO" | sort -u`
  (quita wildcards `*.`, pasa a minúsculas y descarta lo que no sea subdominio real del raíz, p.ej.
  `dominio.dominio` o entradas con espacios).
- Combina subfinder + crtsh, deduplica y guarda en `./out/subs.txt`.

## 2 · Liveness (qué está vivo)
Resuelve y comprueba cuáles responden por HTTP(S):
- `dnsx <dominio>` leyendo la lista por stdin → descarta los que no resuelven.
- `httpx <host>` con flags útiles: `-silent -status-code -title -tech-detect -web-server -ip -cname`.
  Hazlo host a host (o pásale la lista) y quédate con los VIVOS. Guarda en `./out/live.txt`.
- Anota el `CNAME`: un CNAME a un servicio externo sin reclamar = posible **subdomain takeover**
  (hallazgo alto por sí mismo; márcalo en señales).
- **CLASIFICA scope:** si responde por HTTP = público (objetivo válido). Si NO responde y tiene
  naming de sistema interno (hosc/msfc/gsfc/jpl/ops/vpn/rsa/mgmt/internal…) o IP privada → va a la
  lista "⚠️ posible interno / fuera de scope — verificar", NO es objetivo (ver scoring.md).

## 3 · Fingerprint (tecnología)
Por cada host vivo identifica el stack:
- De `httpx -tech-detect -web-server` saca CMS/framework/servidor y versión si aparece.
- `headers <url>` para `Server`, `X-Powered-By`, cookies, cabeceras de seguridad (ausencia = señal).
- `wafw00f <url>` para saber si hay WAF (afecta a pruebas futuras, no al score de superficie).

## 4 · Descubrimiento de contenido (funcionalidad y endpoints)
Entiende QUÉ hace cada host prometedor (no fuerza bruta masiva: criterio):
- `katana <url> -silent` → crawl para rutas/endpoints/parámetros y bundles JS.
- Sondea rutas de alto valor con `headers`/`http` (solo las clave, no cientos a ciegas):
  `/login /admin /api /swagger /graphql /actuator /.git/ /.env /robots.txt /sitemap.xml`.
  Interpreta: `200` en `/.git/` o `/swagger` = oro; `401/403` en `/admin` = existe y protegido
  (sigue siendo señal); `500` = error que puede filtrar.
- `nuclei <url>` (ligero, solo exposiciones/misconfig: tags `exposure,misconfiguration,tech`)
  para confirmar paneles, `.git`, backups, default creds, debug. No lo uses para explotar.

- **`wayback <dominio>`** (Wayback Machine, pasivo) → URLs históricas de `*.dominio`: rutas,
  parámetros y subdominios DEPRECADOS. Prueba con `http` cuáles siguen respondiendo hoy: un
  endpoint viejo aún vivo suele estar sin mantener (alta probabilidad de vuln). Ver scoring.md.
  Si devuelve HTML o vacío (archive.org a veces está caído/temporarily offline), NO insistas:
  continúa sin Wayback y anótalo; las URLs de katana cubren parte.

## 5 · OSINT (contexto, opcional)
Señales externas que suben la probabilidad:
- `trufflehog` sobre JS/descargas ya recogidas en `./loot` (secretos).
- Las URLs de `wayback` (módulo 4) también alimentan descubrimiento de subdominios/endpoints.

## 6 · Priorización (el entregable)
Con todo lo anterior, PUNTÚA cada host según el modelo de scoring (ver scoring.md) y produce:
- `out/recon.json` — lista de activos RANKEADA (score desc).
- `report.md` (recon.md) — tabla priorizada + por qué cada uno es prometedor.

## Ritmo según el perfil (del encargo)
- **Pasivo**: SOLO módulos 1 y 5 pasivos (crtsh/subfinder/OSINT). Cero toques al objetivo.
  No hagas httpx/katana/nuclei contra los hosts. Útil para VDP estricto o stealth.
- **Estándar** (defecto): módulos 1–4 con sondeo LIGERO (httpx, headers, rutas clave, katana).
- **Ruidoso**: además, brute de subdominios con wordlist y content discovery agresivo. SOLO en
  labs/entornos autorizados que toleren ruido; NUNCA contra producción sensible o VDP.
Respeta el perfil que indique el encargo; si no se indica, usa **Estándar**.
