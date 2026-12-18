"""Audit AWS IAM policies for over-broad and escalation-prone grants."""
from .model import Finding, Principal, Statement
from .audit import audit

__all__ = ["Finding", "Principal", "Statement", "audit"]
__version__ = "0.1.0"
