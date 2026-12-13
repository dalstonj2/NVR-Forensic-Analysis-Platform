import os
os.environ.setdefault("DB_ENCRYPTION_KEY", "test-forensic-database-at-rest-encryption-key-2026")
os.environ.setdefault("AUDIT_HMAC_SECRET", "test-forensic-audit-log-hmac-seal-secret-2026")
os.environ.setdefault("EVIDENCE_HMAC_SECRET", "test-forensic-evidence-hmac-secret-2026")
import tempfile
import pytest
from pathlib import Path
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

from app.core.database import Base, get_db
from app.core.security import hash_password, create_access_token
from app.core.rbac import UserRole
from app.models.user import User
from app.main import app

TEST_DB_PATH = Path(tempfile.gettempdir()) / "test_forensics.db"
TEST_DATABASE_URL = f"sqlite:///{TEST_DB_PATH}"

test_engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})

@event.listens_for(test_engine, "connect")
def set_test_sqlite_pragmas(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA secure_delete = ON")
        cursor.execute("PRAGMA temp_store = MEMORY")
    finally:
        cursor.close()

TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    import sys
    root_dir = Path(__file__).resolve().parent.parent.parent
    if str(root_dir) not in sys.path:
        sys.path.insert(0, str(root_dir))
    
    from sample_evidence.generate_samples import clean_and_generate_all, clean_all_samples
    clean_and_generate_all()

    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    Base.metadata.create_all(bind=test_engine)
    
    # Enforce SQLite engine-level triggers preventing DELETE or UPDATE on audit_logs
    with test_engine.connect() as conn:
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
    
    # Seed all five forensic role accounts
    session = TestingSessionLocal()

    try:
        session.add_all([
            User(
                username="test_examiner",
                hashed_password=hash_password("TestPassword2026!"),
                full_name="Detective John Doe",
                role=UserRole.EXAMINER.value,
                is_active=True,
            ),
            User(
                username="test_admin",
                hashed_password=hash_password("AdminPassword2026!"),
                full_name="Lab Admin Smith",
                role=UserRole.ADMIN.value,
                is_active=True,
            ),
            User(
                username="test_reviewer",
                hashed_password=hash_password("ReviewerPass2026!"),
                full_name="Case Reviewer Jones",
                role=UserRole.REVIEWER.value,
                is_active=True,
            ),
            User(
                username="test_parser",
                hashed_password=hash_password("ParserPass2026!"),
                full_name="Automated Parser Worker",
                role=UserRole.PARSER_WORKER.value,
                is_active=True,
            ),
            User(
                username="test_auditor",
                hashed_password=hash_password("AuditorPass2026!"),
                full_name="Forensic Auditor Williams",
                role=UserRole.AUDITOR.value,
                is_active=True,
            ),
        ])
        session.commit()
    finally:
        session.close()

    yield

    try:
        test_engine.dispose()
    finally:
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except PermissionError:
                pass
        clean_all_samples()


@pytest.fixture
def db_session():
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)
    
    yield session
    
    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def auth_token():
    return create_access_token(data={"sub": "test_examiner", "role": "EXAMINER", "uid": 1})


@pytest.fixture
def auth_headers(auth_token):
    return {"Authorization": f"Bearer {auth_token}"}


def _make_client(db_sess, headers=None):
    def override_get_db():
        try:
            yield db_sess
        finally:
            pass
    app.dependency_overrides[get_db] = override_get_db
    kwargs = {"headers": headers} if headers else {}
    return TestClient(app, **kwargs)


@pytest.fixture
def client(db_session, auth_headers):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers=auth_headers) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def unauthed_client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def reviewer_client(db_session):
    """Test client authenticated as REVIEWER role."""
    token = create_access_token(data={"sub": "test_reviewer", "role": "REVIEWER", "uid": 3})
    headers = {"Authorization": f"Bearer {token}"}

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers=headers) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def parser_client(db_session):
    """Test client authenticated as PARSER_WORKER role."""
    token = create_access_token(data={"sub": "test_parser", "role": "PARSER_WORKER", "uid": 4})
    headers = {"Authorization": f"Bearer {token}"}

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers=headers) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def auditor_client(db_session):
    """Test client authenticated as AUDITOR role."""
    token = create_access_token(data={"sub": "test_auditor", "role": "AUDITOR", "uid": 5})
    headers = {"Authorization": f"Bearer {token}"}

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers=headers) as test_client:
        yield test_client
    app.dependency_overrides.clear()
