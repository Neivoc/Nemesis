# Playbook · Race conditions (TOCTOU / límites de un solo uso)

Objetivo: detectar operaciones que ASUMEN que ocurren una sola vez y romperlas
enviándolas en paralelo. OWASP 2021: A04 (Insecure Design). CWE-362.

## Cuándo sospechar
Cualquier operación con un límite o efecto único que el servidor comprueba y LUEGO
aplica (ventana TOCTOU):
- Canjear un cupón / código / voucher de un solo uso.
- Aplicar saldo, puntos, reembolso o transferencia.
- Confirmar un pedido / reservar stock limitado.
- Votar, valorar, o cualquier acción "una vez por usuario".
- Procesos de registro/verificación que deberían ser idempotentes.

## Cómo validar (NO asumas: demuéstralo)
1. Prepara la sesión autenticada y el request exacto de la operación (método, cuerpo,
   cabeceras, token/cookie).
2. Lanza N peticiones **en paralelo** (no secuenciales) con:
     bash tools/run-tool.sh replay <target> <N> [args del request]
   Empieza con N=10-20.
3. Observa el efecto del lado servidor: ¿se aplicó el cupón/saldo MÁS de una vez?
   ¿el stock bajó de 0? ¿se crearon pedidos duplicados? Compara el estado antes/después.
4. Confirma: repite el experimento. Un race real es intermitente pero reproducible.

## Prudencia (autorizado, pero mínimo necesario)
- Usa el N más pequeño que demuestre el bug; no lo conviertas en un flood.
- No repitas el ataque decenas de veces una vez demostrado.
- Si implica dinero/saldo real, para en cuanto tengas la PRUEBA y documéntala.

## Reporte
PoC: el request, el N usado, y la evidencia de que el efecto se aplicó >1 vez
(p. ej. "saldo descontado 1 vez pero cupón aplicado 7 veces de 10 intentos").
