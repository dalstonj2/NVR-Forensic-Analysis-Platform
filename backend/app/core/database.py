import os
from pathlib import Path
from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from app.core.config import settings

# Ensure secure directory permissions (0700) for SQLite storage
if settings.DATABASE_URL.startswith("sqlite"):
    db_file_str = settings.DATABASE_URL.replace("sqlite+pysqlcipher:///", "").replace("sqlite:///", "")
    if db_file_str and not db_file_str.startswith(":memory:"):
        db_path = Path(db_file_str).resolve()
        db_dir = db_path.parent
        db_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(db_dir, 0o700)
            if db_path.exists():
                os.chmod(db_path, 0o600)
        except OSError:
            pass

# For SQLite, check_same_thread=False allows multi-threaded access in FastAPI
connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=settings.DEBUG,
)

@event.listens_for(engine, "connect")
def set_sqlite_security_pragmas(dbapi_connection, connection_record):
    """
    Enforces SQLite security pragmas:
    1. SQLCipher key and compatibility if using encrypted engine
    2. PRAGMA secure_delete = ON (zeros out deleted records immediately)
    3. PRAGMA temp_store = MEMORY (keeps temporary tables and query artifacts in RAM)
    """
    cursor = dbapi_connection.cursor()
    try:
        if settings.DATABASE_URL.startswith("sqlite+pysqlcipher") and settings.DB_ENCRYPTION_KEY:
            cursor.execute(f"PRAGMA key = '{settings.DB_ENCRYPTION_KEY}'")
            cursor.execute("PRAGMA cipher_compatibility = 4")
        
        if settings.DATABASE_URL.startswith("sqlite"):
            cursor.execute("PRAGMA secure_delete = ON")
            cursor.execute("PRAGMA temp_store = MEMORY")
    finally:
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """Dependency that yields a database session and safely closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Creates all database tables defined in models and seeds default forensic user accounts."""
    # Import all models to ensure metadata registration
    import app.models  # noqa: F401
    from app.models.user import User
    from app.core.security import hash_password
    from app.core.rbac import UserRole
    from sqlalchemy import text
    
    Base.metadata.create_all(bind=engine)
    
    # Ensure backward compatible column additions for SQLite
    if settings.DATABASE_URL.startswith("sqlite"):
        from sqlalchemy import inspect
        with engine.connect() as conn:
            inspector = inspect(conn)
            if "cases" in inspector.get_table_names():
                existing_cols = {c["name"] for c in inspector.get_columns("cases")}
                needed_cols = [
                    ("fir_number", "VARCHAR(100)"),
                    ("police_station", "VARCHAR(200)"),
                    ("district_state", "VARCHAR(200)"),
                    ("court_name", "VARCHAR(255)"),
                    ("seizure_panchnama_no", "VARCHAR(100)"),
                    ("investigating_officer_name", "VARCHAR(200)"),
                    ("investigating_officer_badge", "VARCHAR(100)"),
                ]
                for col_name, col_type in needed_cols:
                    if col_name not in existing_cols:
                        conn.execute(text(f"ALTER TABLE cases ADD COLUMN {col_name} {col_type}"))

            if "evidence_items" in inspector.get_table_names():
                existing_ev_cols = {c["name"] for c in inspector.get_columns("evidence_items")}
                needed_ev_cols = [
                    ("processing_copy_path", "VARCHAR(512)"),
                    ("manifest_path", "VARCHAR(512)"),
                    ("is_read_only", "BOOLEAN DEFAULT 0"),
                    ("preserved_at", "TIMESTAMP"),
                    ("deregistered_at", "TIMESTAMP"),
                    ("deregistration_reason", "TEXT"),
                ]
                for col_name, col_type in needed_ev_cols:
                    if col_name not in existing_ev_cols:
                        conn.execute(text(f"ALTER TABLE evidence_items ADD COLUMN {col_name} {col_type}"))
            conn.commit()

    # Enforce SQLite engine-level triggers preventing DELETE or UPDATE on audit_logs
    if settings.DATABASE_URL.startswith("sqlite"):
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
                BEFORE DELETE ON audit_logs
                BEGIN
                    SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are strictly append-only. DELETE rejected.');
                END;
            """))
            conn.execute(text("""
                CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
                BEFORE UPDATE ON audit_logs
                BEGIN
                    SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are immutable. UPDATE rejected.');
                END;
            """))
            conn.commit()

    # Seed default initial accounts if no users exist
    db = SessionLocal()

    try:
        if db.query(User).count() == 0:
            default_users = [
                User(
                    username="admin",
                    hashed_password=hash_password("ForensicAdmin2026!"),
                    full_name="Forensic Lab Administrator",
                    role=UserRole.ADMIN.value,
                    is_active=True,
                ),
                User(
                    username="examiner",
                    hashed_password=hash_password("ForensicExaminer2026!"),
                    full_name="Lead Forensic Examiner",
                    role=UserRole.EXAMINER.value,
                    is_active=True,
                ),
                User(
                    username="reviewer",
                    hashed_password=hash_password("ForensicReviewer2026!"),
                    full_name="Case Reviewer",
                    role=UserRole.REVIEWER.value,
                    is_active=True,
                ),
                User(
                    username="parser_worker",
                    hashed_password=hash_password("ForensicParser2026!"),
                    full_name="Automated Parser Worker",
                    role=UserRole.PARSER_WORKER.value,
                    is_active=True,
                ),
                User(
                    username="auditor",
                    hashed_password=hash_password("ForensicAuditor2026!"),
                    full_name="Forensic Auditor",
                    role=UserRole.AUDITOR.value,
                    is_active=True,
                ),
            ]
            db.add_all(default_users)
            db.commit()
    finally:
        db.close()

