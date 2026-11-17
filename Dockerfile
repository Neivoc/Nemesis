# ============================================================
# CAPA 1 · Caja de herramientas (SIN lógica de negocio)
# Solo scanners + runtimes. El harness (triage.sh, scope.sh, llm-scan.sh,
# skills/) vive en el REPO y se monta en tiempo de ejecución.
# ============================================================
FROM kalilinux/kali-rolling

LABEL org.opencontainers.image.title="kali-linuxia" \
      org.opencontainers.image.description="Toolbox para pentest interno autorizado (solo herramientas)"

ENV DEBIAN_FRONTEND=noninteractive

# --- Herramientas de sistema + scanners ---
# Recon/superficie: httpx-toolkit, katana. TLS: testssl.sh. Wordlists: seclists.
# Activo no destructivo: dalfox (XSS), arjun (params), trufflehog (secretos). SQLi: sqlmap.
# Runtime IA: nodejs/npm. jwt_tool se instala aparte (abajo); garak va on-demand.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nmap \
        nuclei \
        sqlmap \
        ffuf \
        dalfox \
        arjun \
        wafw00f \
        trufflehog \
        httpx-toolkit \
        katana \
        testssl.sh \
        seclists \
        nodejs \
        npm \
        jq \
        curl \
        git \
        ca-certificates \
        python3 \
        python3-venv && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Alias para nombres canónicos: el paquete deja httpx-toolkit y testssl.
RUN ln -sf /usr/bin/httpx-toolkit /usr/local/bin/httpx && \
    ln -sf /usr/bin/testssl /usr/local/bin/testssl.sh

# --- Recon/enum (ProjectDiscovery): subfinder (subdominios) + dnsx (resolución) ---
# Se HORNEAN: son esenciales para recon. El resto de tools de la allowlist que falten se instalan
# BAJO DEMANDA en run-tool.sh (apt, repos de Kali, auditado) — imagen ligera sin perder capacidad.
# Fallback en el build por si cambian de nombre; run-tool.sh las instalaría igualmente.
RUN (apt-get update && apt-get install -y --no-install-recommends subfinder dnsx) \
    || echo "WARN: subfinder/dnsx no vía apt; run-tool.sh los instalará bajo demanda"; \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# --- CLI de IA: OpenCode (backend DeepSeek) ---
# Versión PINNEADA (fija) para reproducibilidad: 'agent.sh' usa 'opencode run --auto', que
# existe en 1.19.5. Sin fijar, un rebuild futuro cogería "la última" y ese flag podría cambiar
# y romper el pipeline. Para subir de versión: cambia el número aquí a propósito y revisa --auto.
RUN curl -fsSL https://opencode.ai/install | bash -s -- --version 1.19.5
ENV PATH="/root/.opencode/bin:${PATH}"

# --- Navegador REAL headless (Playwright) + servidor MCP de Playwright ---
# Da al agente un navegador para XSS que requiere render (DOM-based / almacenado) y para
# interactuar con un chatbot/SPA como un usuario. El acotado al host autorizado se impone
# en tiempo de ejecución con --allowed-origins (ver agent.sh), no aquí.
# AGENT_BROWSER=1 es el marcador que agent.sh usa para saber que la imagen SÍ trae navegador
# (con la imagen vieja, sin esta env, el agente corre sin navegador: cambio retrocompatible).
# NOTA: NO se usa 'playwright install --with-deps' porque su lista de deps apunta a nombres
# de paquete de Ubuntu (libasound2, ttf-unifont...) que en Kali/Debian trixie tienen otro
# nombre (libasound2t64, fonts-unifont...). Instalamos las deps a mano y luego el navegador.
# Versión del servidor MCP de Playwright, FUENTE ÚNICA DE VERDAD (la comparte agent.sh
# vía AGENT_PW_MCP_VER). El Chromium horneado se instala con la MISMA versión de playwright
# que empaqueta este MCP (par emparejado) -> evita el bug "Invalid URL" por desajuste.
# Si subes esta versión, RECONSTRUYE la imagen para rehornear el Chromium emparejado.
ENV AGENT_PW_MCP_VER=0.0.85
RUN apt-get update && apt-get install -y --no-install-recommends \
        libnss3 libnspr4 libdbus-1-3 libatk1.0-0t64 libatk-bridge2.0-0t64 \
        libcups2t64 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 \
        libxrandr2 libgbm1 libasound2t64 libatspi2.0-0t64 libpango-1.0-0 libcairo2 \
        libx11-6 libxcb1 libxext6 libxi6 fonts-liberation fonts-unifont && \
    apt-get clean && rm -rf /var/lib/apt/lists/* && \
    PW_VER="$(npm view @playwright/mcp@${AGENT_PW_MCP_VER} dependencies.playwright)" && \
    echo "[build] @playwright/mcp@${AGENT_PW_MCP_VER} empaqueta playwright@${PW_VER}; horneando par emparejado" && \
    npm install -g "@playwright/mcp@${AGENT_PW_MCP_VER}" "playwright@${PW_VER}" && \
    npx -y "playwright@${PW_VER}" install chromium
# AGENT_BROWSER=1: la imagen trae navegador. AGENT_PW_BAKED=1: el Chromium horneado está
# EMPAREJADO con @playwright/mcp@$AGENT_PW_MCP_VER, así agent.sh lo COPIA a .pw (sin descargar).
ENV AGENT_BROWSER=1 AGENT_PW_BAKED=1

# garak (escáner LLM) NO se hornea: arrastra PyTorch (~6.7GB). Se instala
# on-demand en llm-scan.sh, solo cuando se prueba un chatbot (fase gateada).

# --- jwt_tool: análisis/ataque de JWT (faceta jwt) ---
# Desde GitHub (no hay paquete apt estable); venv propio + wrapper en PATH.
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool && \
    python3 -m venv /opt/jwt_tool/venv && \
    /opt/jwt_tool/venv/bin/pip install --no-cache-dir -r /opt/jwt_tool/requirements.txt && \
    printf '#!/bin/sh\nexec /opt/jwt_tool/venv/bin/python /opt/jwt_tool/jwt_tool.py "$@"\n' \
        > /usr/local/bin/jwt_tool && \
    chmod +x /usr/local/bin/jwt_tool

# --- Plantillas de nuclei horneadas en la imagen (reproducibilidad) ---
RUN nuclei -update-templates -silent || true

# dnsgen (permutaciones de subdominios para enumeración PROFUNDA, perfil ruidoso). Python puro;
# venv propio para no chocar con PEP668 (externally-managed) de Debian trixie, + symlink en PATH.
# El brute DNS en sí lo hace dnsx (-w) sobre las wordlists de seclists (ya horneadas); dnsgen solo
# genera las variantes. Si falla, run-tool.sh devuelve 'no disponible' y el recon degrada sin romper.
# Va al FINAL a propósito: así un rebuild cachea el navegador y solo construye esta capa.
RUN python3 -m venv /opt/dnsgen/venv \
    && /opt/dnsgen/venv/bin/pip install --no-cache-dir -q dnsgen \
    && ln -sf /opt/dnsgen/venv/bin/dnsgen /usr/local/bin/dnsgen \
    || echo "WARN: dnsgen no se horneó; las permutaciones quedarán no disponibles"

WORKDIR /work
CMD ["/bin/bash"]
