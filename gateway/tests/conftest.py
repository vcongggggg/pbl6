import os

import pytest
from fastapi.testclient import TestClient

# Ensure test environment variables are set (before importing app.main/config)
os.environ["APP_ENV"] = "test"
os.environ.setdefault("ADMIN_API_KEY", "pbl6-pytest-ephemeral-admin-key-2026")
os.environ["DATABASE_URL"] = "sqlite:///./data/test_waf.db"
os.environ["TARGET_API_URL"] = "http://vulnerable-api:5000"
os.environ["WAF_MODE"] = "MONITOR_ONLY"
os.environ.setdefault("EXPOSE_DEBUG_HEADERS", "true")

# Remove existing stale test db (plus WAL/SHM sidecars) before importing and initializing
test_db_path = "./data/test_waf.db"


def _remove_sqlite_files(db_path: str) -> None:
    """Remove SQLite DB and any -wal/-shm sidecar files."""
    for suffix in ("", "-wal", "-shm"):
        candidate = f"{db_path}{suffix}"
        if os.path.exists(candidate):
            try:
                os.remove(candidate)
            except OSError:
                pass


_remove_sqlite_files(test_db_path)

from app.api.proxy import flush_background_logs  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import engine, init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Initializes clean test database schema."""
    Base.metadata.drop_all(bind=engine)
    init_db()
    yield
    # Drain async writer, drop schema, dispose pooled handles, then delete DB + WAL/SHM
    flush_background_logs(timeout=5.0)
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    _remove_sqlite_files(test_db_path)


@pytest.fixture
def client() -> TestClient:
    """Provides a TestClient instance for testing FastAPI routes."""
    with TestClient(app) as test_client:
        yield test_client
