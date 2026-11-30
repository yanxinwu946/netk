#!/usr/bin/env python3
"""Development launcher: ``python netk.py ...`` keeps working after the refactor.

The implementation lives in ``src/netk/`` so it can be imported, tested and typed
like a normal package. For the single-file artifact, run::

    python tools/build_single.py      # -> dist/netk.pyz

The 0.1.0 single-file implementation is kept in ``legacy/netk-0.1.0.py``.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from netk.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
