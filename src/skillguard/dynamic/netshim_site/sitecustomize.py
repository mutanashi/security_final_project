"""Mounted at /runner/netshim/sitecustomize.py for user-mode fake-network runs.

Python processes a Skill starts itself (without -E) find this on PYTHONPATH and get
the same connection redirect as the entrypoint; see netshim.py.
"""

try:
    import netshim

    netshim.install()
except Exception:  # never stop the Skill's own interpreter from starting
    pass
