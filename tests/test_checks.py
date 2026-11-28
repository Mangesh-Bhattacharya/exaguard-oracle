"""Every control is exercised against a known-bad and a known-good bundle."""
import tempfile
import unittest
from pathlib import Path

from exaguard.checks import REGISTRY, run_all
from exaguard.core.collector import Collector
from exaguard.core.model import Status
from exaguard.core.platform_info import detect_host

HOST = detect_host()

# A bundle where every control should be satisfied.
GOOD = {
    "sshd_config": ("PermitRootLogin no\nPasswordAuthentication no\n"
                    "Ciphers aes256-gcm@openssh.com,aes256-ctr\n"
                    "MACs hmac-sha2-512,hmac-sha2-256\n"),
    "passwd": "root:x:0:0:root:/root:/bin/bash\noracle:x:1001:1001::/home/oracle:/bin/bash\n",
    "login_defs": "PASS_MAX_DAYS\t90\nPASS_MIN_LEN\t14\n",
    "sysctl": ("net.ipv4.conf.all.accept_source_route = 0\n"
               "net.ipv4.conf.all.accept_redirects = 0\n"
               "net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.tcp_syncookies = 1\n"),
    "auditctl": "enabled 1\nfailure 1\n",
    "firewalld": "running\n",
    "listening": ("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
                  "tcp LISTEN 0 128 0.0.0.0:7879 0.0.0.0:* users:((\"cellsrv\",pid=2,fd=4))\n"),
    "chrony": "Reference ID    : 0A141E05 (ntp1)\nStratum         : 3\n",
    "imageinfo": "Active image version: 24.1.2.0.0.250118\nActive image status: success\n",
    "cell_detail": ("\t name: \t cell01\n\t httpsAccess: \t 10.0.0.0/24\n"
                    "\t notificationMethod: \t mail\n\t smtpToAddr: \t soc@example.com\n"),
    "cell_users": "\t name: \t cellmonitor\n",
    "cell_roles": "\t name: \t monitor_role\n",
    "cell_keys": "\t 918273645546372819aabbccddeeff00112233\n",
    "cell_griddisk": "DATA_CD_00_cell01 ONLINE active\n",
    "dbserver_detail": "\t name: \t db01\n\t releaseVersion: \t 24.1.2.0.0.250118\n",
    "crs_status": "CRS-4537: Cluster Ready Services is online\n",
    "ibstat": "CA 'mlx5_0'\n\tPort 1:\n\t\tState: Active\n\t\tPhysical state: LinkUp\n",
    "ip_link": "3: re0: <UP> mtu 2300 qdisc mq state UP\n",
    "ilom_users": ("ID  Name   Callin Link Auth IPMI Msg Channel Priv Limit\n"
                   "1   sec_admin_a true true true ADMINISTRATOR\n"),
    "sqlnet_ora": ("SQLNET.ENCRYPTION_SERVER=REQUIRED\n"
                   "SQLNET.ENCRYPTION_TYPES_SERVER=(AES256)\n"
                   "SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED\n"
                   "TCP.VALIDNODE_CHECKING=YES\nTCP.INVITED_NODES=(app01,app02)\n"),
    "listener_ora": "ADMIN_RESTRICTIONS_LISTENER=ON\n",
    "init_params": ("*.audit_trail='DB,EXTENDED'\n*.remote_os_authent=FALSE\n"
                    "*.wallet_root='/u01/app/oracle/admin/EXADB/wallet'\n"
                    "*.sec_max_failed_login_attempts=3\n"),
}


def bundle_from(mapping):
    d = tempfile.mkdtemp(prefix="exaguard-test-")
    for key, text in mapping.items():
        Path(d, f"{key}.txt").write_text(text, encoding="utf-8")
    return d


class TestDemoBundle(unittest.TestCase):
    """The shipped demo bundle must be deliberately insecure and must parse."""

    @classmethod
    def setUpClass(cls):
        col = Collector(mode="demo")
        cls.findings, cls.errors = run_all(col, HOST)
        cls.by_id = {f.check_id: f for f in cls.findings}

    def test_no_check_raised(self):
        self.assertEqual(self.errors, [], f"checks raised: {self.errors}")

    def test_every_registered_check_produced_a_finding(self):
        self.assertEqual(set(self.by_id), set(REGISTRY),
                         "some checks returned None against the demo bundle")

    def test_known_bad_controls_fail(self):
        expected_fail = [
            "EXA-OS-001",    # PermitRootLogin yes
            "EXA-OS-004",    # svcacct has UID 0
            "EXA-OS-005",    # tempuser has an empty password
            "EXA-OS-003",    # 3des-cbc offered
            "EXA-CELL-001",  # no security keys
            "EXA-CELL-003",  # 19.3 image
            "EXA-CELL-004",  # httpsAccess ALL
            "EXA-DB-001",    # 19.3 image
            "EXA-DB-003",    # audit_trail NONE, no wallet
            "EXA-NET-001",   # ACCEPTED + 3DES
            "EXA-NET-002",   # ADMIN_RESTRICTIONS unset
            "EXA-ILOM-001",  # root and oracle present
        ]
        for cid in expected_fail:
            self.assertIs(self.by_id[cid].status, Status.FAIL,
                          f"{cid} should FAIL on the demo bundle")

    def test_known_good_controls_pass(self):
        for cid in ("EXA-OS-007", "EXA-DB-002", "EXA-OS-010"):
            self.assertIs(self.by_id[cid].status, Status.PASS,
                          f"{cid} should PASS on the demo bundle")

    def test_warnings_where_expected(self):
        for cid in ("EXA-OS-006", "EXA-OS-008", "EXA-OS-009", "EXA-FAB-001",
                    "EXA-FAB-002", "EXA-NET-003", "EXA-CELL-005", "EXA-CELL-006"):
            self.assertIs(self.by_id[cid].status, Status.WARN,
                          f"{cid} should WARN on the demo bundle")

    def test_every_failing_finding_has_actionable_text(self):
        for f in self.findings:
            if f.status in (Status.FAIL, Status.WARN):
                self.assertTrue(f.rationale.strip(), f"{f.check_id} has no rationale")
                self.assertTrue(f.remediation.strip(), f"{f.check_id} has no remediation")
                self.assertTrue(f.detected_value, f"{f.check_id} has no detected value")


class TestHardenedBundle(unittest.TestCase):
    """The same checks against a compliant rack must come back clean."""

    @classmethod
    def setUpClass(cls):
        cls.dir = bundle_from(GOOD)
        col = Collector(mode="bundle", bundle_dir=cls.dir)
        cls.findings, cls.errors = run_all(col, HOST)
        cls.by_id = {f.check_id: f for f in cls.findings}

    def test_no_errors(self):
        self.assertEqual(self.errors, [])

    def test_nothing_fails(self):
        failing = [f.check_id for f in self.findings if f.status is Status.FAIL]
        self.assertEqual(failing, [], f"hardened bundle still failing: {failing}")

    def test_nothing_warns(self):
        warning = [f.check_id for f in self.findings if f.status is Status.WARN]
        self.assertEqual(warning, [], f"hardened bundle still warning: {warning}")

    def test_score_is_perfect(self):
        from exaguard.core.model import Assessment
        a = Assessment(host={}, started_at="t")
        a.findings = self.findings
        self.assertEqual(a.score, 100)
        self.assertEqual(a.grade, "A")


class TestMissingEvidence(unittest.TestCase):
    """An empty bundle must skip cleanly rather than fail or crash."""

    @classmethod
    def setUpClass(cls):
        cls.dir = bundle_from({})
        col = Collector(mode="bundle", bundle_dir=cls.dir)
        cls.findings, cls.errors = run_all(col, HOST)

    def test_no_errors(self):
        self.assertEqual(self.errors, [])

    def test_nothing_is_reported_as_failing(self):
        for f in self.findings:
            self.assertIn(f.status, (Status.SKIPPED,),
                          f"{f.check_id} returned {f.status.value} with no evidence")

    def test_skips_name_the_missing_evidence(self):
        for f in self.findings:
            if f.status is Status.SKIPPED:
                self.assertTrue(f.detected_value, f"{f.check_id} skip has no explanation")


class TestGarbageEvidence(unittest.TestCase):
    """Malformed input must never crash a check."""

    def test_binary_and_nonsense_input(self):
        junk = dict.fromkeys(GOOD, "\x00ÿ garbage ]]][[[ \n" * 20)
        d = bundle_from(junk)
        col = Collector(mode="bundle", bundle_dir=d)
        findings, errors = run_all(col, HOST)
        self.assertEqual(errors, [], f"garbage input crashed checks: {errors}")
        self.assertTrue(findings)


class TestRegistryHygiene(unittest.TestCase):
    def test_ids_are_unique_and_well_formed(self):
        for cid in REGISTRY:
            self.assertRegex(cid, r"^EXA-[A-Z]+-\d{3}$")

    def test_every_check_has_a_component_and_title(self):
        for c in REGISTRY.values():
            self.assertTrue(c.title.strip())
            self.assertTrue(c.component.strip())


if __name__ == "__main__":
    unittest.main()
