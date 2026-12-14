import os
from dotenv import load_dotenv
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.engine import make_url

load_dotenv()


def get_database_url() -> str:
    raw_url = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./deepsecure.db")
    url = make_url(raw_url)

    if url.drivername in ("postgres", "postgresql"):
        url = url.set(drivername="postgresql+asyncpg")
        url = url.difference_update_query(["sslmode", "channel_binding"])

    return url.render_as_string(hide_password=False)


DATABASE_URL = get_database_url()
DB_ECHO = os.getenv("DB_ECHO", "false").lower() in ("true", "1", "yes")

engine_kwargs = {"echo": DB_ECHO}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    raw_url = os.getenv("DATABASE_URL", "")
    is_neon = "neon.tech" in raw_url.lower()
    has_ssl_request = "sslmode=" in raw_url.lower() or "ssl=" in raw_url.lower()
    if is_neon or has_ssl_request:
        engine_kwargs["connect_args"] = {"ssl": "require"}

engine = create_async_engine(
    DATABASE_URL,
    **engine_kwargs
)


class Base(DeclarativeBase):
    pass


AsyncSessionLocal = sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False
)


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


async def init_db():
    from app.models.user import User  # noqa: F401
    from app.models.scan import Scan  # noqa: F401
    from app.models.vulnerability import Vulnerability  # noqa: F401
    from app.models.login_security import LoginSecurityState  # noqa: F401
    from app.models.password_reset_token import PasswordResetToken  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
