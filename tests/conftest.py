# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Shared test setup.

The application modules rely on ``sys.path`` tweaks (top-level ``iec_data``,
``goose/`` and ``goose_listener/`` on the path): the tests reproduce the path
layout of ``po_service.py``. Nothing here sends or captures packets, except on
``lo``.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(__file__).resolve().parent / "data"

for sub in ("", "goose", "goose_listener", "svgenerator", "svlistener_view"):
    p = str(ROOT / sub) if sub else str(ROOT)
    if p not in sys.path:
        sys.path.insert(0, p)
