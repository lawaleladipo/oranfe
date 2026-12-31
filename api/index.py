"""Vercel Python FastAPI entrypoint for Oranfe.

Exports the genuine FastAPI `app` directly (required by Vercel's FastAPI runtime preset).
Path restoration for `vercel.json` rewrites (`/api/index?__omni_path=...`) runs inside the
app's outermost `VercelPathRestoreMiddleware`.
"""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from oranfe.api.app import VercelPathRestoreMiddleware as VercelPathRestoreASGI, app  # noqa: E402, F401
