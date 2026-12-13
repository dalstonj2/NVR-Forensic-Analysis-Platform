from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.core.database import init_db
from app.core.logging import audit_logger
from app.api.v1.router import api_router

# Ensure parsers are imported and registered in registry
import app.parsers  # noqa: F401


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events: startup and shutdown."""
    audit_logger.info("Initializing Forensic Database and Tables...")
    init_db()
    audit_logger.info(f"{settings.APP_NAME} started successfully.")
    yield
    audit_logger.info("Shutting down forensic platform.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Multi-Vendor DVR/NVR Forensic Acquisition, Extraction, and Analysis API",
    lifespan=lifespan,
    docs_url="/docs" if settings.ENABLE_DOCS else None,
    redoc_url="/redoc" if settings.ENABLE_DOCS else None,
    openapi_url="/openapi.json" if settings.ENABLE_DOCS else None,
)

# Enable CORS restricted to configured trusted origins
if settings.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
        allow_headers=["Authorization", "Content-Type", "Accept", "X-Requested-With"],
    )

from pathlib import Path
from fastapi import Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Global exception handler preventing internal stack trace or path exposure."""
    audit_logger.exception(f"Unhandled exception during {request.method} {request.url.path}")
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal server error occurred."},
    )


# Mount API v1 router
app.include_router(api_router, prefix=settings.API_V1_PREFIX)

FRONTEND_DIR = settings.BASE_DIR / "frontend"
if FRONTEND_DIR.exists():
    js_dir = FRONTEND_DIR / "js"
    css_dir = FRONTEND_DIR / "css"
    assets_dir = FRONTEND_DIR / "assets"
    if js_dir.exists():
        app.mount("/js", StaticFiles(directory=str(js_dir)), name="frontend_js")
    if css_dir.exists():
        app.mount("/css", StaticFiles(directory=str(css_dir)), name="frontend_css")
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend_assets")
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="frontend_static")

    @app.get("/app")
    @app.get("/app/{full_path:path}")
    def serve_frontend():
        """Serves the standalone forensic desktop-first web frontend."""
        return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/")
def root():
    """Root status endpoint."""
    if FRONTEND_DIR.exists():
        return FileResponse(FRONTEND_DIR / "index.html")
    data = {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "online",
    }
    if settings.ENABLE_DOCS:
        data["docs"] = "/docs"
    return data


@app.get("/health")
def health_check():
    """Health check endpoint for monitoring."""
    return {"status": "healthy", "version": settings.APP_VERSION}

