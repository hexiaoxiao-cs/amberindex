"""Lightweight FastAPI Web UI for AmberIndex (LXC-native, zero Node.js build required)."""

from amberindex.web.app import WebServices, create_app

__all__ = ["WebServices", "create_app"]
