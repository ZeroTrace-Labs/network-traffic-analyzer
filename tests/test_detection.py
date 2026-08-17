"""
tests/test_detection.py

Unit tests for detection.syn_scan, detection.port_scan, and
detection.engine using synthetic PacketRecord objects — no real capture or
Scapy dependency needed, since detection operates purely on the
already-parsed metadata model.
"""

from __future__ import annotations

import unittest

from config import DetectionConfig
from core.models import PacketRecord, Protocol, Severity
from detection.engine import DetectionEngine
from detection.port_scan import PortScanDetector
from detection.syn_scan import SynScanDetector


def make_record(
    src_ip="10.0.0.5",
    dst_ip="10.0.0.9",
    dst_port=80,
    protocol=Protocol.TCP,
    tcp_flags="S",
    timestamp=0.0,
    size=64,
):
    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        size=size,
        src_port=44444,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        ttl=64,
    )


class TestSynScanDetector(unittest.TestCase):
    def setUp(self):
        self.config = DetectionConfig(
            syn_scan_port_threshold=5,
            syn_scan_window_seconds=10.0,
            medium_multiplier=1.5,
            high_multiplier=2.5,
        )
        self.detector = SynScanDetector(self.config)

    def test_no_alert_below_threshold(self):
        alert = None
        for port in range(4):
            alert = self.detector.observe(make_record(dst_port=8000 + port, timestamp=float(port)))
        self.assertIsNone(alert)

    def test_alert_fires_at_threshold(self):
        alert = None
        for port in range(5):
            alert = self.detector.observe(make_record(dst_port=9000 + port, timestamp=float(port)))
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule, "SYN_SCAN")
        self.assertEqual(alert.severity, Severity.LOW)

    def test_non_syn_packets_are_ignored(self):
        alert = None
        for port in range(10):
            # "SA" is a completed-handshake response, not a bare SYN scan probe.
            alert = self.detector.observe(
                make_record(dst_port=9500 + port, tcp_flags="SA", timestamp=float(port))
            )
        self.assertIsNone(alert)

    def test_events_outside_window_are_pruned(self):
        # First burst of 4 distinct ports, far in the past relative to the
        # second burst — should not combine to cross the threshold.
        for port in range(4):
            self.detector.observe(make_record(dst_port=1000 + port, timestamp=float(port)))
        alert = None
        for port in range(4):
            alert = self.detector.observe(make_record(dst_port=2000 + port, timestamp=100.0 + port))
        self.assertIsNone(alert)  # only 4 distinct ports within the recent window

    def test_severity_escalates_with_more_ports(self):
        # Severity is a pure function of evidence count vs. threshold
        # multipliers, so test it directly rather than through the
        # timing-sensitive observe()/cooldown path (covered separately).
        # threshold=5, medium_multiplier=1.5 -> 7.5, high_multiplier=2.5 -> 12.5
        self.assertEqual(self.detector._severity_for(5), Severity.LOW)
        self.assertEqual(self.detector._severity_for(8), Severity.MEDIUM)
        self.assertEqual(self.detector._severity_for(13), Severity.HIGH)


class TestPortScanDetector(unittest.TestCase):
    def setUp(self):
        self.config = DetectionConfig(
            port_scan_port_threshold=5,
            port_scan_window_seconds=10.0,
        )
        self.detector = PortScanDetector(self.config)

    def test_alert_fires_when_many_ports_on_one_host(self):
        alert = None
        # Exactly `port_scan_port_threshold` distinct ports, so the alert
        # fires on the final packet (further packets would be cooldown-
        # suppressed, which is covered by test_udp_traffic_also_counted's
        # sibling behavior in the SYN-scan cooldown tests).
        for port in range(5):
            alert = self.detector.observe(
                make_record(dst_ip="10.0.0.9", dst_port=port + 1, tcp_flags="SA", timestamp=float(port))
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule, "PORT_SCAN")
        self.assertEqual(alert.dst_ip, "10.0.0.9")

    def test_different_destinations_do_not_combine(self):
        alert = None
        for port in range(4):
            alert = self.detector.observe(make_record(dst_ip="10.0.0.9", dst_port=port, timestamp=float(port)))
        for port in range(4):
            alert = self.detector.observe(make_record(dst_ip="10.0.0.10", dst_port=port, timestamp=float(port)))
        self.assertIsNone(alert)

    def test_udp_traffic_also_counted(self):
        alert = None
        for port in range(5):
            alert = self.detector.observe(
                make_record(dst_ip="10.0.0.9", dst_port=port, protocol=Protocol.UDP, tcp_flags=None, timestamp=float(port))
            )
        self.assertIsNotNone(alert)


class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        self.config = DetectionConfig(
            syn_scan_port_threshold=3,
            syn_scan_window_seconds=10.0,
            port_scan_port_threshold=3,
            port_scan_window_seconds=10.0,
        )
        self.raised = []
        self.engine = DetectionEngine(self.config, on_alert=self.raised.append)

    def test_watchlist_populated_after_alert(self):
        for port in range(4):
            self.engine.observe(make_record(dst_port=port, timestamp=float(port)))
        watchlist = self.engine.watchlist_snapshot()
        self.assertTrue(any(entry.ip == "10.0.0.5" for entry in watchlist))
        self.assertGreaterEqual(len(self.raised), 1)

    def test_recent_alerts_returns_log(self):
        for port in range(4):
            self.engine.observe(make_record(dst_port=port, timestamp=float(port)))
        alerts = self.engine.recent_alerts()
        self.assertGreaterEqual(len(alerts), 1)

    def test_reset_clears_watchlist_and_alerts(self):
        for port in range(4):
            self.engine.observe(make_record(dst_port=port, timestamp=float(port)))
        self.engine.reset()
        self.assertEqual(self.engine.watchlist_snapshot(), [])
        self.assertEqual(self.engine.recent_alerts(), [])

    def test_benign_low_volume_traffic_raises_no_alerts(self):
        raised = []
        engine = DetectionEngine(self.config, on_alert=raised.append)
        engine.observe(make_record(dst_port=80, tcp_flags="SA", timestamp=0.0))
        engine.observe(make_record(dst_port=443, tcp_flags="SA", timestamp=1.0))
        self.assertEqual(raised, [])


if __name__ == "__main__":
    unittest.main()
