FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AMM_AI_MODEL_DIR=/opt/models
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py train.py test_app.py ./
RUN python train.py && useradd --system --uid 10001 --home-dir /nonexistent amm-ai \
    && chown -R amm-ai:amm-ai /app /opt/models
USER 10001:10001
EXPOSE 9200
ENTRYPOINT ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9200", "--workers", "1"]
