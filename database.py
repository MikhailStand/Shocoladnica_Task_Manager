from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

BASE_DIR = Path(__file__).resolve().parent
DATABASE_URL = f"sqlite:///{BASE_DIR / 'shokoladnica.db'}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


def init_db() -> None:
    """Создаёт таблицы базы данных, если они ещё не созданы."""
    import models  # noqa: F401  # импорт нужен, чтобы SQLAlchemy увидел модели

    Base.metadata.create_all(bind=engine)


def get_db():
    """Dependency для FastAPI: выдаёт подключение к БД и корректно закрывает его."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
