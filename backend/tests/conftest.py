import sys
from pathlib import Path

BACKEND_FOLDER = Path(__file__).resolve().parents[1]

if str(BACKEND_FOLDER) not in sys.path:
    sys.path.insert(0, str(BACKEND_FOLDER))