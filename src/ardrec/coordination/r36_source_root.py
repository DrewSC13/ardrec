"""Explicit local configuration for read-only retained sources; no authority."""
import os
from pathlib import Path

ENV = 'ARDREC_DEV_RETAINED_ROOT'


def retained_root() -> Path:
    """Require explicit, absolute, non-symlink directory; no implicit search."""
    raw = os.environ.get(ENV)
    if not raw:
        raise ValueError('retained_root_not_configured')
    root = Path(raw)
    if not root.is_absolute() or '..' in root.parts or root == Path('/'):
        raise ValueError('retained_root_invalid')
    if any(part.is_symlink() for part in (root, *root.parents)) or not root.is_dir():
        raise ValueError('retained_root_invalid')
    return root
