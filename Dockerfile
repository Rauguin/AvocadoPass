FROM python:3.12-slim

# evita .pyc e buffers; tudo offline
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PA_HOST=0.0.0.0 PA_PORT=5000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p storage

EXPOSE 5000
# servidor de produção leve; bind controlado pelo compose (127.0.0.1)
CMD ["python", "app.py"]
