# Playbook · CSV / Formula Injection (en exportaciones)

Si la app deja exportar datos a CSV/XLS/XLSX (informes, listados, "descargar export") y esos
datos incluyen campos que TÚ controlas (nombre, comentario, descripción, mensaje), prueba
inyección de fórmula. Al abrir el fichero en Excel/LibreOffice/Sheets, la fórmula se ejecuta en
la máquina de QUIEN lo abre. Mapea a A03:2021.

## Cómo
1. Encuentra un campo que acabe en un export (p.ej. tu nombre de perfil, un comentario).
2. Inyecta un valor que empiece por `=`, `+`, `-`, `@` o tab/CR seguidos de fórmula. PoC inocua:
   `=1+1` (comprueba que se evalúa a `2` al abrir), o para demostrar impacto sin dañar:
   `=HYPERLINK("http://<host-en-scope>/x","click")`. NO uses fórmulas que invoquen comandos
   (`=cmd|...`) contra máquinas reales: describe ese impacto en vez de dispararlo.
3. Genera el export y confirma que el campo se escribió SIN neutralizar (sin comilla simple
   delante ni escape). Si se evalúa como fórmula → vulnerable.

## Impacto
Desde fuga de datos (DDE/HYPERLINK exfiltrando celdas a un host) hasta ejecución de comandos en
el equipo de la víctima que abre el export. Reporta el máximo demostrado de forma segura y
recomienda prefijar los valores peligrosos con comilla simple o neutralizar `= + - @`.
