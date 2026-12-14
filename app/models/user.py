from sqlalchemy import String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    username: Mapped[str] = mapped_column(
        String(50),
        unique=True,
        nullable=False,
        index=True
    )
    email: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
        index=True
    )
    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    is_active: Mapped[bool] = mapped_column(
        default=True
    )
    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="user",
        server_default=text("'user'")
    )

    login_security_state = relationship(
        "LoginSecurityState",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
    )

    scans = relationship(
        "Scan",
        back_populates="user",
        cascade="all, delete-orphan"
    )


from app.models.login_security import LoginSecurityState  # noqa: F401, E402