from functools import lru_cache

from minio import Minio

from qrypta.config import get_settings


@lru_cache
def object_store() -> Minio:
    settings = get_settings()
    return Minio(settings.minio_endpoint, access_key=settings.minio_access_key, secret_key=settings.minio_secret_key.get_secret_value(), secure=settings.environment == "production")


def ensure_private_bucket() -> None:
    settings = get_settings()
    client = object_store()
    if not client.bucket_exists(settings.minio_bucket):
        client.make_bucket(settings.minio_bucket)
    # MinIO buckets are private by default. No anonymous policy is installed.

