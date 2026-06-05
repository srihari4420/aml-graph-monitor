# ---------------------------------------------------------------------------
# Stage 1 — builder
# Installs dependencies and seeds the package into a clean layer.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency manifest first (layer cache optimisation)
COPY pyproject.toml .
COPY aml_graph/ aml_graph/

# Install into a prefix directory for clean copy into runtime stage
RUN pip install --upgrade pip \
 && pip install --prefix=/install --no-cache-dir ".[dev]"


# ---------------------------------------------------------------------------
# Stage 2 — runtime
# Minimal image — no build tools, runs as non-root user.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

WORKDIR /app

# Non-root user for security
RUN groupadd --gid 1001 appgroup \
 && useradd --uid 1001 --gid appgroup --shell /bin/bash --create-home appuser

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy application source
COPY --chown=appuser:appgroup aml_graph/ aml_graph/

# Switch to non-root
USER appuser

# Expose FastAPI port
EXPOSE 8000

# Health check — hits the /health endpoint every 30s
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Start the API
CMD ["python", "-m", "uvicorn", "aml_graph.api.main:app", \
     "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]