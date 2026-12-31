"""Importing this package registers every analysis module."""
from . import management, nat, objects, operations, relations, rules, segmentation, vpn  # noqa: F401
from .base import MODULES  # noqa: F401
