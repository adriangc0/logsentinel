FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir . && useradd --create-home sentinel
USER sentinel
WORKDIR /logs
ENTRYPOINT ["logsentinel"]
CMD ["--help"]
