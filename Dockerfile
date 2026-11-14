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

# --- CLI de IA: OpenCode (backend DeepSeek) ---
RUN curl -fsSL https://opencode.ai/install | bash
ENV PATH="/root/.opencode/bin:${PATH}"

# --- Navegador REAL headless (Playwright) + servidor MCP de Playwright ---
# Da al agente un navegador para XSS que requiere render (DOM-based / almacenado) y para
# interactuar con un chatbot/SPA como un usuario. El acotado al host autorizado se impone
# en tiempo de ejecución con --allowed-origins (ver agent.sh), no aquí.
# AGENT_BROWSER=1 es el marcador que agent.sh usa para saber que la imagen SÍ trae navegador
# (con la imagen vieja, sin esta env, el agente corre sin navegador: cambio retrocompatible).
RUN npm install -g @playwright/mcp@0.0.41 playwright@1.56.0 && \
    npx -y playwright@1.56.0 install --with-deps chromium
ENV AGENT_BROWSER=1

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

WORKDIR /work
CMD ["/bin/bash"]
