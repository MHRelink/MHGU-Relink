# SPDX-License-Identifier: GPL-3.0-only
# Part of a work derived from the MIT-licensed original hub server, Copyright (c) 2026 Rokk; see LICENSE-MIT.

"""MHGU hub server (Python + MHGF federation)."""

from .config import Config, Peer, Settings
from .server import Server

__all__ = ["Config", "Peer", "Server", "Settings"]
__version__ = "0.2.0"
