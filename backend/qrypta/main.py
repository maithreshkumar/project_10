from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from qrypta.api.router import router
from qrypta.config import get_settings
from qrypta.database import SessionFactory
from qrypta.models import Organization
from qrypta.storage import ensure_private_bucket
from sqlalchemy import select
from fastapi.concurrency import run_in_threadpool

settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    await run_in_threadpool(ensure_private_bucket)
    if settings.environment == "development":
        async with SessionFactory() as session:
            organization_id = "00000000-0000-0000-0000-000000000001"
            if await session.scalar(select(Organization).where(Organization.id == organization_id)) is None:
                session.add(Organization(id=organization_id, name="Local development"))
                await session.commit()
    yield


app = FastAPI(title="Qrypta API", version="0.1.0", docs_url="/docs" if settings.environment == "development" else None, redoc_url=None, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_credentials=True, allow_methods=["GET", "POST", "PUT"], allow_headers=["Authorization", "Content-Type"])
app.include_router(router)


@app.exception_handler(Exception)
async def unhandled(_: Request, __: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": "internal error"})
