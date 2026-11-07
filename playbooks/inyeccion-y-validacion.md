# Playbook · Inyección y validación de entradas (SQLi, NoSQLi, comandos, path)

Objetivo: cuando el reconocimiento revele parámetros o endpoints que reciben
entrada del usuario, PROBAR si validan/sanean, de forma no destructiva.
OWASP Top 10 2021: A03 (Injection).

## Cuándo ejecutar
- `arjun`/`katana` descubren parámetros (query, body JSON, headers).
- La API expone endpoints tipo `/rest/...`, `/api/...`, búsquedas, logins, filtros.
- Cualquier campo reflejado en la respuesta o que altere el resultado.

## Cómo probar (con `run-tool.sh http`, no destructivo primero)
1. **Línea base**: manda el request normal y guarda código, tamaño y tiempo.
2. **SQLi booleana**: compara `' AND 1=1-- -` vs `' AND 1=2-- -` (o `1 OR 1=1`).
   Si la respuesta cambia de forma consistente → candidato fuerte.
3. **SQLi por error**: inyecta `'`, `"`, `)` y busca errores SQL en la respuesta.
4. **SQLi ciega por tiempo**: payload tipo `' AND SLEEP(3)-- -` (MySQL) /
   `'||pg_sleep(3)--` (Postgres); confirma si el tiempo sube ~3s de forma estable.
   Repite 2-3 veces para descartar latencia de red.
5. **NoSQLi**: en JSON prueba `{"email":{"$ne":null},"password":{"$ne":null}}`.
6. **Validación de entradas**: tipos inesperados, negativos, overflow, cantidades
   `0`/negativas, strings larguísimos, `../`, caracteres unicode/control.

## Confirmación y sqlmap
- NO lances exfiltración masiva ni escritura. El objetivo es DEMOSTRAR, no vaciar la BD.
- Si confirmas un candidato booleano/tiempo y necesitas verificarlo, dilo en el informe
  como "confirmable con sqlmap en modo lectura (`--batch --technique=BT --level=2`)".
  sqlmap destructivo (`--os-shell`, `--dump` masivo, escritura) NO se usa aquí.

## Reporte
PoC mínima reproducible: el request crudo (base vs payload), la diferencia observada
(código/tamaño/tiempo), el parámetro y el endpoint. Un solo PoC claro vale más que diez
payloads a ciegas.
