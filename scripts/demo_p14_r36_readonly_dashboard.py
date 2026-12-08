#!/usr/bin/env python3
"""Compatibility launcher for the single R36.2 product implementation."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from ardrec.coordination.r36_product_cli import main

if __name__ == '__main__':
    raise SystemExit(main())
