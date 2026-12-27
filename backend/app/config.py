"""VEILNET local settings and processing limits."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = Path(
    os.environ.get("VEILNET_DATA_DIR", str(PROJECT_ROOT / "data"))
).expanduser()

TEMP_DIR = DATA_DIR / "tmp"

DB_PATH = Path(
    os.environ.get(
        "VEILNET_DB_PATH",
        str(DATA_DIR / "veilnet.sqlite3"),
    )
).expanduser()

# Older storage code may use this name.
DATABASE_PATH = DB_PATH


def _positive_int(name: str, default: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if value < 1:
        raise RuntimeError(f"{name} must be greater than zero")
    return value


MAX_UPLOAD_BYTES = _positive_int(
    "VEILNET_MAX_UPLOAD_BYTES",
    250 * 1024 * 1024,
)
MAX_PACKETS = _positive_int("VEILNET_MAX_PACKETS", 500_000)
MAX_FLOWS = _positive_int("VEILNET_MAX_FLOWS", 20_000)