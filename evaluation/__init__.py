"""Shared paths for reports and local tools running from the source checkout."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_LAMBDAS = str(ROOT / "src/lambdas")
if _LAMBDAS not in sys.path:
    sys.path.insert(0, _LAMBDAS)
