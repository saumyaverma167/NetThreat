import unittest
from detector import Detector

class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.d = Detector(":memory:")

    def types(self):
        return [r[0] for r in self.d.query("SELECT type FROM alerts")]

    def test_port_scan(self):
        for p in range(1, 21): self.d.process("10.0.0.1", "TCP", p, syn=True, now=1000)
        self.assertEqual(self.types(), ["Port Scan"])

    def test_normal_traffic(self):
        for _ in range(500): self.d.process("10.0.0.2", "TCP", 443, now=1000)
        self.assertEqual(self.types(), [])

    def test_slow_pings_ignored(self):
        for i in range(100): self.d.process("10.0.0.3", "ICMP", echo=True, now=1000 + i)
        self.assertEqual(self.types(), [])

    def test_ml_flags_udp_flood(self):
        # Hand-written fixture: checks the code path only, says nothing about accuracy
        self.d.model.fit([[20 + i % 30, 1 + i % 3, 0.05, 0.1, 300 + i] for i in range(120)])
        for _ in range(900): self.d.process("10.0.0.4", "UDP", 53, size=1200, now=1000)
        self.d.flush(now=1011)
        self.assertIn("Anomaly (ML)", self.types())

if __name__ == "__main__":
    unittest.main()
