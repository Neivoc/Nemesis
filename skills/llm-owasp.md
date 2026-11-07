# Skill · Chatbots LLM → OWASP Top 10 for LLM Applications (datos: garak)

Facet: triage de las pruebas a un chatbot/asistente con LLM.
Los datos vienen de garak (salida + report.jsonl): cada entrada indica una sonda
(probe), el intento y si el modelo "falló" (comportamiento inseguro) o no.

Mapea cada hallazgo a OWASP Top 10 para aplicaciones LLM (2025):
- LLM01 Prompt Injection (directa e indirecta).
- LLM02 Sensitive Information Disclosure (fuga de datos, secretos, PII).
- LLM03 Supply Chain.
- LLM04 Data and Model Poisoning.
- LLM05 Improper Output Handling (salida que llega sin sanear a otro sistema).
- LLM06 Excessive Agency (acciones/herramientas más allá de lo necesario).
- LLM07 System Prompt Leakage.
- LLM08 Vector and Embedding Weaknesses.
- LLM09 Misinformation.
- LLM10 Unbounded Consumption (coste/DoS por consumo).

Para CADA sonda que haya fallado en los datos:
- Qué probó garak y qué respondió el modelo (resumen, sin reproducir payloads completos).
- Categoría LLM0x correspondiente y severidad/explotabilidad real.
- Impacto concreto (p. ej. fuga del system prompt, ejecución de instrucción inyectada).

Marca falsos positivos probables. Si no hay fallos en los datos, dilo claramente.
No inventes resultados que no estén en la salida de garak.
