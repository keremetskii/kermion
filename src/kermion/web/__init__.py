"""Local-first ARTEX-style Web Console & Control Plane API (`127.0.0.1:8787`)."""

from .app import create_app

__all__ = ["create_app"]
