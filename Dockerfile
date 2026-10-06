FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY inference_service/requirements.txt /app/inference_service/requirements.txt
RUN pip install --no-cache-dir -r /app/inference_service/requirements.txt
COPY zro_attest /app/zro_attest
COPY inference_service /app/inference_service
COPY proxy /app/proxy
COPY audit_harness /app/audit_harness

RUN addgroup --system zro && adduser --system --ingroup zro zro
USER zro

EXPOSE 8000
CMD ["uvicorn", "inference_service.app:app", "--host", "0.0.0.0", "--port", "8000"]
