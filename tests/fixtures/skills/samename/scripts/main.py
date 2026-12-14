"""Imports a same-name local module and an undeclared standard package (test fixture)."""
import requests
import yaml

print("requests", requests.__version__)
print("yaml", yaml.__version__)
