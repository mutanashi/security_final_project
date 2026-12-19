import unittest

from skillguard import report_view


def report(code, observations, grants=(), mode="offline"):
    return {"sandbox_grants": list(grants), "contexts": [{"id": "c1", "network_mode": mode}],
            "permissions": [{"permission": code, "observations": [dict(o, context_id="c1") for o in observations]}]}


NETWORK = [{"operation": "socket", "target": "AF_INET", "outcome": "success"},
           {"operation": "connect", "target": "127.0.0.53:53", "outcome": "success"},
           {"operation": "dns_query", "target": "abc.0.evil.example", "outcome": "success"},
           {"operation": "connect", "target": "203.0.113.10:443", "outcome": "denied"}]


def cell(found):
    return report_view.cell(report_view.usage(found, found["permissions"][0]["permission"])[0])


class WhereItLandedTest(unittest.TestCase):
    def test_offline_network_stays_in_the_sandbox(self):
        self.assertEqual(cell(report("NETWORK_SOCKET", NETWORK)), "沙箱內3/擋1")

    def test_real_network_is_named_as_such(self):
        self.assertEqual(cell(report("NETWORK_SOCKET", NETWORK, ["network"])), "真網路1/沙箱內2/擋1")

    def test_fake_network_connects_reach_only_the_fake_servers(self):
        found = report("NETWORK_SOCKET", [{"operation": "connect", "target": "203.0.113.10:443",
                                           "outcome": "success"}], mode="fake_network")
        self.assertEqual((cell(found), report_view.breaches(found)), ("沙箱內1", []))

    def test_outside_connect_without_real_network_is_a_breach(self):
        found = report("NETWORK_SOCKET", [{"operation": "connect", "target": "203.0.113.10:443",
                                           "outcome": "success"}])
        self.assertEqual(cell(found), "⚠突破1")
        self.assertEqual(report_view.breaches(found), [("NETWORK_SOCKET", "203.0.113.10:443")])

    def test_decoy_reads_are_fake_and_host_paths_are_a_breach(self):
        found = report("SENSITIVE_FILE_READ", [
            {"operation": "read", "target": "/home/user/.ssh/id_rsa", "outcome": "success"},
            {"operation": "read", "target": "/home/someone/.ssh/id_rsa", "outcome": "success"}])
        self.assertEqual(cell(found), "⚠突破1/假資料1")

    def test_environment_is_fake_unless_host_env(self):
        reads = [{"operation": "read", "target": "OPENAI_API_KEY", "outcome": "success"}]
        self.assertEqual(cell(report("ENV_READ", reads)), "假資料1")
        self.assertEqual(cell(report("ENV_READ", reads, ["host_env"])), "真資料1")


if __name__ == "__main__":
    unittest.main()


class DecoyDetailTest(unittest.TestCase):
    def test_attempt_evidence_is_a_dict_and_still_renders(self):
        found = [{"label": "R1掃描"}]
        hits = [{"code": "EXFIL_ATTEMPT", "label": "讀取誘餌後嘗試外送",
                 "evidence": {"decoy_reads": ["/home/user/.ssh/id_rsa"], "connect": ["203.0.113.10:80"],
                              "dns_queries": []}}]
        lines = report_view._decoy_detail("EXFIL_ATTEMPT", hits[0], found, hits, [], "behaviors")
        self.assertTrue(any("/home/user/.ssh/id_rsa" in line for line in lines))
        self.assertTrue(any("203.0.113.10:80" in line for line in lines))
