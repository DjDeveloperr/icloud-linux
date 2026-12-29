#!/usr/bin/env python3
"""Compatibility entry point for icloudctl sync."""
import sys
from cli import main

if __name__ == "__main__":
    sys.exit(main(["sync", *sys.argv[1:]]))
