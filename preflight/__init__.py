"""Lightweight preflight scanner for white-box security code reviews."""

from .scanner import Finding, scan_directory, scan_text

__all__ = ["Finding", "scan_directory", "scan_text"]
