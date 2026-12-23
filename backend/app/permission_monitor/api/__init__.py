"""Phase 6 API package."""

__all__ = ["create_app"]


def __getattr__(name):
    if name == "create_app":
        from .main import create_app

        return create_app
    raise AttributeError(name)
