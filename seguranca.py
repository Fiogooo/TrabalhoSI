#!/usr/bin/env python3
"""Entrypoint da Ferramenta Criptográfica de Integridade e Assinatura Digital."""

from __future__ import annotations

import sys

from src.cli import main

if __name__ == "__main__":
    sys.exit(main())
