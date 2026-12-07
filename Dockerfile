# Minimal zero-dependency stdio MCP container for Glama / Smithery / Docker sandboxes
# Remote zero-auth Streamable HTTP MCP is also live at: https://wyresup.com/mcp
FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/ihyatafsir/wyrenet-mcp" \
      org.opencontainers.image.description="WyreNet Global VPN-Free E2EE A2A & MCP Hub (38 Python stdio tools + 11 <5ms oracles)" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN useradd --create-home --shell /bin/sh mcpuser
WORKDIR /app
COPY --chown=mcpuser:mcpuser idle-agent.py /app/idle-agent.py
RUN chmod +x /app/idle-agent.py

USER mcpuser
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "/app/idle-agent.py", "--mcp-stdio"]
