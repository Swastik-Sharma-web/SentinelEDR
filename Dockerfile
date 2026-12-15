# Stage 1: Build React + Vite frontend
FROM node:22-slim AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci --silent
COPY frontend/ ./
RUN npm run build

# Stage 2: Python FastAPI + ML Runtime
FROM python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINELEDR_AUTO_STREAM=1 \
    SENTINELEDR_DRY_RUN=1

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY api/ ./api/
COPY ml/ ./ml/
COPY features/ ./features/
COPY detection/ ./detection/
COPY storage/ ./storage/
COPY defense/ ./defense/
COPY telemetry/ ./telemetry/
COPY rules/ ./rules/
COPY logs/ ./logs/
COPY data/ ./data/
COPY main.py ./
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

# Ensure non-root HF Spaces user can write SQLite WAL, logs, and auto-trained models
RUN mkdir -p /app/data /app/logs /app/ml/models && \
    chmod -R 777 /app/data /app/logs /app/ml

EXPOSE 7860
CMD ["sh", "-c", "uvicorn api.server:app --host 0.0.0.0 --port ${PORT:-7860}"]
