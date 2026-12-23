FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --create-home --shell /bin/bash kermion

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY sql ./sql
COPY configs ./configs

RUN pip install --upgrade pip && pip install ".[analytics,postgres]"

USER kermion

EXPOSE 8787

ENTRYPOINT ["kermion"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787"]
