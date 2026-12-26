# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The JSON state files of the po services: read without failing, written in one step.

A file that cannot be read (truncated by a power cut, edited by hand) must
neither stop the service nor be lost: :func:`read_json` logs it, keeps a copy
next to it (``flows.json.unreadable``) and returns the default.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


def keep_copy(path: Path) -> None:
    """Copy ``path`` to ``<name>.unreadable`` before a save overwrites what could not be read."""
    copy = path.with_name(path.name + ".unreadable")
    try:
        shutil.copy2(path, copy)
        log.warning(f"[State] {path} is kept as {copy.name}")
    except OSError as exc:
        log.error(f"[State] Cannot copy {path} to {copy.name}: {exc}")


def read_json(path: Path, default: Any = None) -> Any:
    """The content of ``path``; ``default`` when it does not exist or cannot be read."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except ValueError as exc:  # malformed JSON or UTF-8
        log.error(f"[State] Cannot load {path}: {exc}")
        keep_copy(path)
        return default
    except OSError as exc:
        log.error(f"[State] Cannot load {path}: {exc}")
        return default


def write_json(path: Path, payload: Any, *, sort_keys: bool = False) -> None:
    """Replace ``path`` with ``payload``: a reader sees the old content or the new one, whole.

    Each call has its own temporary file, so two at a time do not mix. OSError,
    TypeError or ValueError when it cannot be written: the file is then unchanged.
    """
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=sort_keys)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(name, path.stat().st_mode & 0o777 if path.exists() else 0o644)  # mkstemp gives 0600
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
