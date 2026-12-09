"""Test package for `profiles` preserving legacy `profiles/tests.py` discovery."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

_legacy_tests_py = Path(__file__).resolve().parent.parent / "tests.py"
if _legacy_tests_py.is_file():
    _spec = importlib.util.spec_from_file_location("profiles._legacy_tests_module", _legacy_tests_py)
    if _spec is not None and _spec.loader is not None:
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        for _attr_name in dir(_mod):
            _attr = getattr(_mod, _attr_name)
            if isinstance(_attr, type) and issubclass(_attr, unittest.TestCase) and _attr is not unittest.TestCase:
                globals()[_attr_name] = _attr
