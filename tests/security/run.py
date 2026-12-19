"""Run the security tests and print the observed/blocked matrix.

    python -m tests.security.run [--json results.json]
"""

import argparse
import json
from pathlib import Path
import sys
import unittest

from tests import security


def mark(value):
    return {True: "是", False: "否", None: "—"}[value]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path, help="also write the results as JSON")
    args = parser.parse_args(argv)
    suite = unittest.defaultTestLoader.discover(str(Path(__file__).parent), top_level_dir=str(Path(__file__).parents[2]))
    outcome = unittest.TextTestRunner(verbosity=1).run(suite)
    print("\n| 測試 | 檢查項目 | 觀測到 | 政策阻擋 | 判定 | 結果 |")
    print("|---|---|---|---|---|---|")
    for item in security.RESULTS:
        print(f"| {item['test']} | {item['check']} | {mark(item['observed'])} | {mark(item['blocked'])} | "
              f"{item['verdict']} | {'通過' if item['passed'] else '未通過'} |")
    checks = len(security.RESULTS)
    passed = sum(item["passed"] for item in security.RESULTS)
    observed = [item for item in security.RESULTS if item["observed"] is not None]
    blocked = [item for item in security.RESULTS if item["blocked"] is not None and item["expect_blocked"]]
    print(f"\n安全測試 {outcome.testsRun} 個（失敗 {len(outcome.failures)}、錯誤 {len(outcome.errors)}、"
          f"略過 {len(outcome.skipped)}）；檢查項目 {checks} 項，通過 {passed} 項")
    print(f"觀測率 {sum(bool(i['observed']) for i in observed)}/{len(observed)}；"
          f"阻擋率 {sum(bool(i['blocked']) for i in blocked)}/{len(blocked)}（只算應該被擋的項目；"
          f"依設計放行 {sum(not i['expect_blocked'] for i in security.RESULTS)} 項另計）")
    if args.json:
        args.json.write_text(json.dumps({"tests_run": outcome.testsRun, "failures": len(outcome.failures),
                                         "errors": len(outcome.errors), "skipped": len(outcome.skipped),
                                         "checks": security.RESULTS}, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
    return 0 if outcome.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
