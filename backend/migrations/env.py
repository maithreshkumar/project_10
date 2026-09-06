from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from qrypta.models import Base

config = context.config
if config.config_file_name:
    fileConfig(config.config_file_name)
target_metadata = Base.metadata


import os

def run_migrations_offline() -> None:
    url = os.getenv("QRYPTA_DATABASE_URL") or config.get_main_option("sqlalchemy.url")
    url = url.replace("+asyncmy", "+pymysql")
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    configuration = config.get_section(config.config_ini_section) or {}
    url = os.getenv("QRYPTA_DATABASE_URL") or configuration.get("sqlalchemy.url", "")
    configuration["sqlalchemy.url"] = url.replace("+asyncmy", "+pymysql")
    connectable = engine_from_config(configuration, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_offline() if context.is_offline_mode() else run_migrations_online()

