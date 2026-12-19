"""ABH2 Offline Network Test Tool."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("abh2-backend")
except PackageNotFoundError:  # running from source without installing
    __version__ = "1.1.0"
