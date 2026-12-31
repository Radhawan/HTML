from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from .config import settings


@lru_cache
def engine() -> Engine:
    url = settings().db_url()
    if url.startswith("sqlite"):
        p = url.removeprefix("sqlite:///")
        if p and p != ":memory:":
            Path(p).parent.mkdir(parents=True, exist_ok=True)
        e = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

        @event.listens_for(e, "connect")
        def _pragma(conn, _):
            c = conn.cursor()
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA secure_delete=ON")
            c.close()
        return e
    return create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)


@lru_cache
def maker() -> sessionmaker[Session]:
    return sessionmaker(engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    with maker()() as s:
        yield s
