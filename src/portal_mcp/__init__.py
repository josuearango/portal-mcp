"""portal-mcp: use web portals as APIs through your own logged-in browser session."""
from importlib.metadata import PackageNotFoundError, version as _version

# The version is defined once, in pyproject.toml; this reads it from the installed package.
try:
    __version__ = _version("portal-mcp")
except PackageNotFoundError:  # a source tree that is not installed
    __version__ = "0+unknown"
