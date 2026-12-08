"""FastAPI service package for ttrev."""

from .app import build_app, build_app_from_env
from .settings import ServerSettings

__all__ = ["ServerSettings", "build_app", "build_app_from_env"]
