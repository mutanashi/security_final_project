"""Optional model assistance: a static review and an agent that drives the Skill.

See backends.py for how each backend is called and isolated, and review.py for
what the model is asked and how its answers are used.
"""

from .backends import BACKENDS, LABELS, LLMError, make_backend  # noqa: F401
