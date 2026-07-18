FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir -e .

RUN adduser --disabled-password --gecos "" scanner
USER scanner

EXPOSE 8501

CMD ["streamlit", "run", "src/attacklens/app.py", "--server.address=0.0.0.0"]
