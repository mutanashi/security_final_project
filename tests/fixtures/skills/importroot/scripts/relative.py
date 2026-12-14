"""Relative import, needs to run as a module (test fixture)."""
from .helper import greet

print("relative", greet())
