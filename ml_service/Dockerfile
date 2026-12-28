# ------------------------------------------------------------------------------
# Production Dockerfile for AI Tool-Call Firewall ML Inference Service
# Optimized for sub-millisecond CPU / GPU inference and minimal image footprint
# ------------------------------------------------------------------------------
FROM python:3.11-slim as base

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    ML_SERVICE_HOST=0.0.0.0 \
    ML_SERVICE_PORT=8081

WORKDIR /app

# Install runtime system libraries (libgomp1 required for ONNX/CatBoost OpenMP)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libgomp1 \
    && rm -rf /var/cache/apt/* /var/lib/apt/lists/*

# Install Python dependencies
COPY ml_service/requirements.txt /app/requirements.txt
RUN pip install --upgrade pip setuptools wheel && \
    pip install -r /app/requirements.txt

# Copy ML Engine code and artifacts
COPY ml_engine/ /app/ml_engine/
COPY ml_service/ /app/ml_service/

# Create non-root user for security
RUN useradd -m -u 10001 appuser && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8081

# Docker Healthcheck
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8081/healthz || exit 1

# Start Uvicorn Server via Modular Entrypoint
CMD ["python", "-m", "ml_service.run"]
