from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration lue depuis les variables d'environnement (ou un fichier .env)."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "Identity Service"
    APP_VERSION: str = "1.0"

    # Base de donnees : PostgreSQL en prod (ex: postgresql+psycopg2://user:pwd@db:5432/identity)
    DATABASE_URL: str = "sqlite:///./identity.db"

    # JWT : valeur par defaut reservee au dev. En prod, definir SECRET_KEY dans
    # l'environnement (ex: python -c "import secrets; print(secrets.token_hex(32))").
    SECRET_KEY: str = "dev-only-secret-key-change-me-in-production-0123456789"
    ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 30

    # Redis : stocke les tokens revoques (logout)
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
