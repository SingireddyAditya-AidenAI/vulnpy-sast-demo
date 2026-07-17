import json
import ast
from typing import Any


def load_session(blob: bytes) -> Any:
    """
    Safely load a session from a JSON blob. Using JSON avoids arbitrary code
    execution risk from pickle when loading untrusted data.
    """
    try:
        return json.loads(blob.decode("utf-8"))
    except Exception:
        # If decoding fails, raise a ValueError to indicate bad input.
        raise ValueError("invalid session data")


def compute(expr: str):
    """
    Safely evaluate a simple Python literal expression using ast.literal_eval.
    This supports numbers, strings, tuples, lists, dicts, booleans and None,
    but not arbitrary code execution.
    """
    try:
        return ast.literal_eval(expr)
    except Exception:
        raise ValueError("invalid expression")
