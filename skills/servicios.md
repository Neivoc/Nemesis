# Skill · Servicios expuestos (datos: nmap)

Facet: análisis de puertos/servicios descubiertos por nmap.
Mapea a OWASP Top 10 2021: A05 (Security Misconfiguration), A06 (Vulnerable & Outdated Components).

Revisa y comenta SOLO lo que aparezca en los datos:
- Servicios de administración accesibles (SSH, RDP, VNC, Telnet, WinRM).
- Bases de datos o colas expuestas (MySQL, Postgres, Redis, Mongo, AMQP, Elastic).
- Versiones concretas de software y si son obsoletas o con CVEs públicos conocidos.
- Servicios en texto plano (FTP, Telnet, HTTP sin TLS) que deberían ir cifrados.
- Banners/encabezados que revelan versión o tecnología innecesariamente.
- Puertos abiertos inesperados para el rol declarado del host.

Para cada punto: severidad (crítica/alta/media/baja), puerto/servicio afectado,
y por qué es un problema. No inventes servicios que no estén en los datos.
