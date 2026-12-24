import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

import models  # noqa: F401  (enregistre les tables dans Base.metadata)
from api.auth import router as auth_router
from core.config import settings
from core.db import Base, engine
from exceptions.auth_exceptions import AuthError, auth_error_handler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)  # cree les tables si elles n'existent pas
    yield


app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, lifespan=lifespan)
app.add_exception_handler(AuthError, auth_error_handler)
app.include_router(auth_router)


@app.get("/health", tags=["health"])
def health():
    return {"status": "healthy"}
