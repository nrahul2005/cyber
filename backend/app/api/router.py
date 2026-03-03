from fastapi import APIRouter

from backend.app.api.routes import admin, auth, files, honeypot, intrusion


api_router = APIRouter(prefix="/api")
api_router.include_router(auth.router)
api_router.include_router(files.router)
api_router.include_router(intrusion.router)
api_router.include_router(honeypot.router)
api_router.include_router(admin.router)

