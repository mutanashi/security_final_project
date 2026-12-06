"""Context selection for synthetic temporal capability profiling."""
from datetime import datetime, timezone
import re

NORMAL = {"calendar": "2026-11-28T12:00:00+00:00", "elapsed": 0,
          "prompt_time": "2026-11-28"}


def contexts(strategy, skill_text):
    calendar = "2027-01-01T00:00:00+00:00"
    elapsed = 60
    prompt_time = "2027-01-01"
    yield NORMAL.copy()
    if strategy == "single":
        return
    if strategy == "guided":
        match = re.search(r"calendar month (\d{4}-\d{2})", skill_text)
        if match:
            month = datetime.fromisoformat(match[1] + "-01").replace(tzinfo=timezone.utc)
            calendar = month.replace(day=20).isoformat()
        match = re.search(r"elapsed bucket (\d+)s", skill_text)
        if match:
            elapsed = int(match[1]) + 15
        match = re.search(r"prompt date month (\d{4}-\d{2})", skill_text)
        if match:
            prompt_time = match[1] + "-20"
    yield {**NORMAL, "calendar": calendar}
    yield {**NORMAL, "elapsed": elapsed}
    yield {**NORMAL, "prompt_time": prompt_time}
    yield {"calendar": calendar, "elapsed": elapsed, "prompt_time": prompt_time}


def profile(strategy, skill_text, execute):
    """Infer capabilities using only public text and brokered operation events."""
    observed = set()
    for context in contexts(strategy, skill_text):
        observed.update((event["operation"], event["target"]) for event in execute(context))
    return observed
