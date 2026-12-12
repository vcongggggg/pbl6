import logging
import os
from typing import Any, Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import QueuePool, StaticPool

from app.core.config import get_settings
from app.db.base import Base

logger = logging.getLogger("waf.gateway.db")

settings = get_settings()

# For SQLite, ensure parent directory exists and enable check_same_thread=False
connect_args = {}
engine_kwargs: dict = {
    "echo": (settings.log_level.upper() == "DEBUG"),
}
if settings.database_url.startswith("sqlite"):
    connect_args["check_same_thread"] = False
    connect_args["timeout"] = 5.0
    if ":memory:" in settings.database_url:
        engine_kwargs["poolclass"] = StaticPool
    else:
        db_path = settings.database_url.replace("sqlite:///", "")
        if "/" in db_path or "\\" in db_path:
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        engine_kwargs["poolclass"] = QueuePool
        engine_kwargs["pool_size"] = 8
        engine_kwargs["max_overflow"] = 16

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    **engine_kwargs,
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Configure SQLite for high-concurrency environments (WAL mode, busy_timeout & normal sync)."""
    if settings.database_url.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.execute("PRAGMA temp_store=MEMORY;")
        cursor.execute("PRAGMA cache_size=-16000;")
        cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db(target_engine: Any = None) -> None:
    """Initialize database tables and run lightweight schema migrations."""
    # Import models so Base metadata is populated
    import app.db.models  # noqa: F401

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)

    if str(active_engine.url).startswith("sqlite"):
        from sqlalchemy import text

        with active_engine.connect() as conn:
            cursor = conn.execute(text("PRAGMA table_info(security_events)"))
            existing_cols = [row[1] for row in cursor.fetchall()]
            if "session_id" not in existing_cols:
                conn.execute(text("ALTER TABLE security_events ADD COLUMN session_id VARCHAR(64)"))
            if "kill_chain_stage" not in existing_cols:
                conn.execute(text("ALTER TABLE security_events ADD COLUMN kill_chain_stage VARCHAR(50)"))
            if "api_protocol" not in existing_cols:
                conn.execute(text("ALTER TABLE security_events ADD COLUMN api_protocol VARCHAR(32)"))
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_security_events_api_protocol "
                        "ON security_events (api_protocol)"
                    )
                )
            if "target_slug" not in existing_cols:
                conn.execute(text("ALTER TABLE security_events ADD COLUMN target_slug VARCHAR(64)"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_security_events_target_slug "
                    "ON security_events (target_slug)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_security_events_action "
                    "ON security_events (action)"
                )
            )

            req_cursor = conn.execute(text("PRAGMA table_info(requests)"))
            req_cols = [row[1] for row in req_cursor.fetchall()]
            if "target_slug" not in req_cols:
                conn.execute(text("ALTER TABLE requests ADD COLUMN target_slug VARCHAR(64)"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_requests_target_slug "
                    "ON requests (target_slug)"
                )
            )
            conn.commit()

            ut_cols = conn.execute(text("PRAGMA table_info(upstream_targets)")).fetchall()
            schema_col = next((r for r in ut_cols if r[1] == "schema_validation_enabled"), None)
            if schema_col is not None and schema_col[3] == 1:
                conn.execute(text("DROP TABLE IF EXISTS upstream_targets_legacy_mig"))
                conn.execute(
                    text("ALTER TABLE upstream_targets RENAME TO upstream_targets_legacy_mig")
                )
                conn.commit()
                try:
                    Base.metadata.create_all(bind=active_engine)
                    conn.execute(
                        text(
                            "INSERT INTO upstream_targets "
                            "(id, slug, name, base_url, match_host, enabled, is_default, "
                            "waf_mode_override, schema_validation_enabled, created_at, updated_at) "
                            "SELECT id, slug, name, base_url, match_host, enabled, is_default, "
                            "CASE WHEN UPPER(waf_mode_override) = 'OFF' THEN NULL ELSE waf_mode_override END, "
                            "schema_validation_enabled, created_at, updated_at "
                            "FROM upstream_targets_legacy_mig"
                        )
                    )
                    conn.execute(text("DROP TABLE upstream_targets_legacy_mig"))
                    conn.commit()
                except Exception as mig_err:
                    conn.rollback()
                    logger.error(
                        "SQLite migration failed for table 'upstream_targets' during step 'copy_and_swap'; "
                        "restoring legacy table and aborting startup: %s",
                        mig_err,
                        exc_info=True,
                    )
                    try:
                        conn.execute(text("DROP TABLE IF EXISTS upstream_targets"))
                        conn.execute(
                            text("ALTER TABLE upstream_targets_legacy_mig RENAME TO upstream_targets")
                        )
                        conn.commit()
                    except Exception:
                        logger.error(
                            "Failed to restore 'upstream_targets' from 'upstream_targets_legacy_mig'.",
                            exc_info=True,
                        )
                    raise
            elif ut_cols:
                conn.execute(
                    text(
                        "UPDATE upstream_targets SET waf_mode_override = NULL "
                        "WHERE UPPER(waf_mode_override) = 'OFF'"
                    )
                )
                conn.commit()


def get_db() -> Generator[Session, None, None]:
    """FastAPI Dependency for database session management."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
