import logging

from .app_factory import create_app


class _AccessLogPathFilter(logging.Filter):
    """Keep the Uvicorn access record without query strings (including OIDC codes)."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Uvicorn HTTP access log arguments: peer, method, request target, protocol, status.
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            record.args = (*args[:2], args[2].partition("?")[0], *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_AccessLogPathFilter())
app = create_app()
