"""Package-qualified import, needs the Skill folder on the path (test fixture)."""
from scripts.helper import greet

print("absolute", greet())
