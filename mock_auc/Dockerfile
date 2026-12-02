# Mock AuC: reference server of the AuC Vector Service API v1.
# Build from the root of the PyHSS tree: docker build -f mock_auc/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app
COPY mock_auc/requirements.txt /app/mock_auc/requirements.txt
RUN pip install --no-cache-dir -r /app/mock_auc/requirements.txt
COPY lib/milenage.py lib/lte.py /app/lib/
COPY mock_auc /app/mock_auc
COPY LICENSE /app/LICENSE
USER 10001
EXPOSE 8443
ENTRYPOINT ["python3", "-m", "mock_auc"]
