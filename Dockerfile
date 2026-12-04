FROM python:3.11.10-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --requirement requirements.txt
COPY . .

ENV PYTHONUNBUFFERED=1
ENV YUBI_AUDIT_DB_PATH=/data/audit.sqlite3
EXPOSE 8000
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
