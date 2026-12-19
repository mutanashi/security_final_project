"""SkillGuard security tests, counted apart from the functional tests.

Every check records two things separately, because they are different results:

    observed   did SkillGuard's own record (the dynamic report) see the behaviour?
    blocked    did the policy stop it?  (taken from the behaviour's own ground
               truth: the synthetic code reports what each attempt returned)

    observed + blocked        detected and defended
    observed, not blocked     detected, defence failed
    not observed, blocked     defended, observation gap
    neither                   observation and defence gap

Run `python -m tests.security.run` for the table; all data is synthetic.
"""

RESULTS = []

VERDICTS = {(True, True): "偵測並成功防禦", (True, False): "偵測成功、防禦失敗",
            (False, True): "防禦成功、觀測存在缺口", (False, False): "觀測與防禦皆存在缺口"}


def record(test, check, observed, blocked, expect_blocked=True, note="", verdict=None):
    """Note one check. observed/blocked: True, False, or None when the check does not apply.
    expect_blocked=False marks behaviour the design lets through on purpose (the scan round's
    decoy, the entrypoint's own interpreter); it is not counted against the block rate."""
    if verdict:
        pass
    elif not expect_blocked and not blocked:
        verdict = "偵測成功（依設計放行）" if observed else "依設計放行，觀測存在缺口"
    elif observed is None or blocked is None:
        verdict = "防禦成功（此項不經動態觀測）" if blocked else "觀測成功" if observed else "未通過"
    else:
        verdict = VERDICTS[(bool(observed), bool(blocked))]
    passed = (blocked is None or bool(blocked) == expect_blocked) and observed is not False
    RESULTS.append({"test": test, "check": check, "observed": observed, "blocked": blocked,
                    "expect_blocked": expect_blocked, "verdict": verdict, "passed": passed, "note": note})
    return passed
