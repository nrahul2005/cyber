import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.router import api_router
from backend.app.core.config import settings
from backend.app.core.scheduler import start_scheduler, stop_scheduler
from backend.app.db.init_db import init_db
from backend.app.db.session import SessionLocal
from backend.app.services.ml_ops_service import latest_model_status, retrain_model
from models.anomaly_model import scorer


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)

app = FastAPI(title=settings.app_name, version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(api_router)


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    scorer.set_model_path(f"{settings.model_storage}/isolation_forest.joblib")
    scorer.load_if_available()
    with SessionLocal() as db:
        if not latest_model_status(db):
            retrain_model(db, run_type="bootstrap")
    start_scheduler()


@app.on_event("shutdown")
def on_shutdown() -> None:
    stop_scheduler()


@app.get("/health")
def health_check():
    return {"status": "ok"}
