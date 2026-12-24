"""Ferrun interactive Textual approval CLI."""

from .client import FerrunUiClient, UiRpcError, format_approval_request

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "FerrunUiClient",
    "UiRpcError",
    "format_approval_request",
]
