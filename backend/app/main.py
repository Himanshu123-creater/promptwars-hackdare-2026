from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router

DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"


def create_app() -> FastAPI:
    app = FastAPI(
        title="PromptShield — AI Security Firewall",
        description=(
            "Modular AI security gateway protecting LLM applications from prompt "
            "injection, jailbreaks, and sensitive data leaks."
        ),
        version="1.0.0",
    )

    raw_origins = (
        os.getenv("CORS_ALLOWED_ORIGINS")
        or os.getenv("PROMPTSHIELD_CORS_ORIGINS")
        or DEFAULT_ORIGINS
    )
    allowed_origins = [
        origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()
    ]

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.exception_handler(Exception)
    async def safe_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Never leak stack traces or internal details to clients
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal security gateway error occurred."},
        )

    app.include_router(api_router)

    # Serve built React frontend in production if present
    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if frontend_dist.is_dir():
        assets_dir = frontend_dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api"):
                return JSONResponse(status_code=404, content={"detail": "Not found"})  # type: ignore[return-value]
            candidate = frontend_dist / full_path
            if full_path and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(frontend_dist / "index.html"))

    return app


app = create_app()
