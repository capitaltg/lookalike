"""lookalike: anonymize structured data while preserving schema and cardinality."""

from .core import Options, anonymize, make_plans
from .guarantee import synthesize
from .io import load, save
from .verify import verify

__version__ = "0.3.0"
__all__ = ["Options", "anonymize", "make_plans", "load", "save", "synthesize", "verify"]
