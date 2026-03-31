from fastapi import APIRouter
from .routes import health_routes, predict_routes, history_routes, model_routes

api_router = APIRouter()

api_router.include_router(health_routes.router, tags=["health"])
api_router.include_router(predict_routes.router, tags=["predict"])
api_router.include_router(history_routes.router, tags=["history"])
api_router.include_router(model_routes.router, tags=["model"])
