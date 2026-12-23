"""Mounted beside clock.py: Python processes a Skill starts itself (without -E) get the
same forward clock as the entrypoint."""

try:
    import clock

    clock.install()
except Exception:  # never stop the Skill's own interpreter from starting
    pass
