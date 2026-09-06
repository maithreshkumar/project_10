FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system qrypta && useradd --system --gid qrypta --create-home qrypta
WORKDIR /app
COPY pyproject.toml ./
RUN mkdir qrypta && touch qrypta/__init__.py && pip install --no-cache-dir .
COPY qrypta ./qrypta
COPY alembic.ini ./
COPY migrations ./migrations
USER qrypta
EXPOSE 8000
CMD ["python", "-m", "qrypta.bootstrap"]
