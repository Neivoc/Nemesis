# SCORING: probabilidad de que un activo tenga vulnerabilidades

El valor del recon está aquí: convertir una lista de subdominios en un **ranking** por
probabilidad de vuln, con justificación. Puntúa 0–100 combinando las señales de abajo. Las
señales son el PISO, no el techo: si ves algo sospechoso que no está listado, súmalo y explícalo.

## Señales (↑ score)

### A · Nombre del subdominio (gratis, solo el string)
- Entornos NO producción (menos hardening, debug on, creds de test): `dev, develop, stg, stage,
  staging, test, qa, uat, sandbox, demo, beta, preprod, pre`.
- Admin / infra / acceso: `admin, adminer, manage, console, cpanel, portal, dashboard, intranet,
  internal, corp, vpn, remote, citrix, rdp, webmail, mail, owa`.
- DevOps/CI expuesto (muy jugoso): `jenkins, gitlab, git, bitbucket, jira, confluence, sonar,
  nexus, artifactory, grafana, kibana, prometheus, vault, consul, rancher, argocd, harbor, k8s`.
- API / auth: `api, api-dev, graphql, rest, gateway, auth, sso, oauth, login, id, account`.
- Legacy / olvidados (tech vieja sin parchear): `old, legacy, bak, backup, archive, v1, temp,
  tmp, deprecated`, años en el nombre (`2012`, `2015`).
- Archivos: `upload, files, cdn, assets, static, media, docs, share, ftp, s3`.

### B · Tecnología (fingerprint)
- Stacks con historial de CVEs graves: WordPress/Drupal/Joomla (plugins), **Moodle** y otros LMS
  (típico en educación), Apache Struts, Tomcat (manager), Jenkins, GitLab, Atlassian (Jira/
  Confluence), Exchange/OWA, Citrix/Fortinet/Pulse (VPN), Spring (actuator), ColdFusion,
  WebLogic, SharePoint, phpMyAdmin.
- Versión vieja detectable en `Server`/`X-Powered-By`.
- Framework en modo **debug** (stack traces, Laravel/Django/Symfony debug visible).

### C · Funcionalidad expuesta
- Login / registro / reset de contraseña → authn/authz, IDOR, fuerza bruta.
- **Subida de archivos** → RCE/webshell (alto).
- Búsqueda o parámetros reflejados → XSS/SQLi.
- **Swagger/OpenAPI o GraphQL con introspection** → BOLA/BFLA, exceso de datos (alto).
- Panel de administración / dashboards.

### D · Exposición / misconfig (señales DIRECTAS, suben mucho)
- `.git/`, `.env`, `.svn/`, backups (`.zip/.sql/.bak/.tar.gz`), **directory listing** abierto.
- `/actuator`, `/debug`, swagger abierto sin auth.
- Cabeceras de seguridad ausentes (CSP, HSTS) — señal menor pero acumulativa.
- Códigos: `401/403` en rutas admin (existe y protegido), `500` (error que filtra).

### E · Anomalía / obscuridad
- **Subdomain takeover**: CNAME a S3/GitHub Pages/Heroku/Azure/Netlify sin reclamar → MÁXIMA
  prioridad (hallazgo directo, no solo superficie).
- Puertos no estándar abiertos (`8080, 8443, 8000, 3000, 5000, 9000, 8888`).
- Certificado auto-firmado, recién emitido (host nuevo/efímero), o SAN con muchos hosts internos.
- Host huérfano / que resuelve a IP privada filtrada.

### F · Contexto / OSINT
- El subdominio aparece en repos GitHub de la org (dorking), en el JS de otros hosts, en Wayback.
- Secretos/credenciales filtrados asociados.

## Cómo combinar (guía, no fórmula rígida)
- Parte de 0. Señales D y E valen mucho (misconfig/takeover son casi-hallazgos). B y C, alto.
  A es barata pero orientativa. F refuerza.
- Varias señales se ACUMULAN: `jenkins.dev.` (A dev + A devops) con panel de login (C) y sin
  cabeceras (D) = prioridad **alta**.
- No infles por ruido: un host vivo y sin ninguna señal es prioridad **baja**, no media.
- Clasifica en **alta (≥60) / media (30–59) / baja (<30)** y ORDENA por score desc.

## Posibles sistemas internos / fuera de scope (NO son objetivo)
Regla de validación de alcance, importante en VDP/bug bounty (donde `*.dominio` incluye mucha
infra interna NO autorizada):
- Si un host **RESPONDE por HTTP** es accesible y **PÚBLICO** → objetivo válido, scoring normal.
- Si un host **NO responde** (muerto/filtrado/timeout) **Y** tiene naming de **sistema interno**
  (`hosc, msfc, gsfc, jpl, ops, vpn, rsa, citrix, owa, mgmt, idp, internal, intranet, corp, sso`
  de operaciones) o resuelve a **IP privada** → es muy probablemente infra interna fuera de
  alcance. NO lo rankees como objetivo: va en una lista aparte **"⚠️ posible interno / fuera de
  scope — verificar autorización"**, y NO intentes alcanzarlo.
Ante la duda, un host no accesible con naming sensible NO es objetivo hasta confirmar el scope del
programa. (Un host accesible con naming "interno" pero público sí se evalúa: lo decide la llegada.)

## URLs históricas (Wayback) — rutas/params/subdominios deprecados
`wayback <dominio>` trae URLs históricas de `*.dominio` (archive.org, pasivo). Úsalas para:
- Descubrir **rutas y endpoints viejos** (paneles, APIs, `/old/`, `/beta/`, `.action`, `.do`…).
- Sacar **parámetros** que ya no aparecen en el HTML actual pero cuyo handler puede seguir vivo.
- Encontrar **subdominios** no vistos por crt.sh/subfinder.
Prueba con `http` cuáles **siguen respondiendo** hoy: un endpoint deprecado aún activo suele estar
sin mantener → alta probabilidad de vuln. Súbelo al score del host correspondiente (señal D/F).

## Salida: out/recon.json
Devuelve un objeto con los activos rankeados (score desc):
```json
{"assets":[
  {"host":"jenkins.dev.ejemplo.com","url":"https://jenkins.dev.ejemplo.com",
   "alive":true,"status":200,"tech":["Jenkins"],"server":"Jetty","title":"Dashboard [Jenkins]",
   "ports":[443,8080],"cname":"","signals":["A:dev","A:devops/jenkins","C:login","D:no-CSP"],
   "score":78,"prioridad":"alta","razon":"Jenkins en entorno dev con panel de login expuesto"}
]}
```
Reglas: un objeto por host vivo relevante; `signals` como etiquetas cortas `Categoría:detalle`;
`razon` en una frase; ORDENADOS por `score` descendente. Si no hay subdominios vivos, `{"assets":[]}`.
