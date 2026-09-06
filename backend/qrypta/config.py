from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="QRYPTA_", extra="ignore")

    environment: str = "development"
    database_url: str = "mysql+asyncmy://qrypta:qrypta@mysql:3306/qrypta"
    redis_url: str = "redis://redis:6379/0"
    minio_endpoint: str = "minio:9000"
    minio_access_key: str = "qrypta"
    minio_secret_key: SecretStr = SecretStr("change-me")
    minio_bucket: str = "qrypta-private"
    jwt_secret: SecretStr = Field(default=SecretStr("development-only-change-me"), min_length=24)
    allowed_origins: list[str] = ["http://localhost:3000"]
    max_upload_bytes: int = 256 * 1024 * 1024
    max_expanded_bytes: int = 2 * 1024 * 1024 * 1024
    max_archive_files: int = 100_000
    max_compression_ratio: int = 200


@lru_cache
def get_settings() -> Settings:
    return Settings()

