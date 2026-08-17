"""
detection/engine.py

Coordinates individual heuristic detectors (SYN-scan, port-scan) and
maintains the threat watchlist shown on the dashboard. Also holds the
recent-alerts log used for CSV export.

DETECTION RULES ARE HEURISTICS. They flag traffic *patterns* consistent
with scanning behavior; they do not prove malicious intent, and they can
and will produce false positives (e.g. a browser prefetching many
connections, a legitimate monitoring/health-check tool, NAT'd networks
where many real users share one IP). Always investigate before acting on
an alert.
"""

from __future__ import annotations

import threading
from collections import deque
from time import time
from typing import Callable, Deque, Dict, List, Optional

from config import DetectionConfig
from core.models import PacketRecord, Severity, ThreatAlert, WatchlistEntry
from detection.port_scan import PortScanDetector
from detection.syn_scan import SynScanDetector

_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2}


class DetectionEngine:
    def __init__(
        self,
        config: DetectionConfig,
        on_alert: Optional[Callable[[ThreatAlert], None]] = None,
        alert_log_maxlen: int = 500,
    ) -> None:
        self.config = config
        self.on_alert = on_alert
        self._syn_detector = SynScanDetector(config)
        self._port_detector = PortScanDetector(config)

        self._lock = threading.Lock()
        self._watchlist: Dict[str, WatchlistEntry] = {}
        self._alert_log: Deque[ThreatAlert] = deque(maxlen=alert_log_maxlen)

    def observe(self, record: PacketRecord) -> List[ThreatAlert]:
        alerts: List[ThreatAlert] = []

        syn_alert = self._syn_detector.observe(record)
        if syn_alert:
            alerts.append(syn_alert)

        port_alert = self._port_detector.observe(record)
        if port_alert:
            alerts.append(port_alert)

        for alert in alerts:
            self._record_alert(alert)
            if self.on_alert:
                try:
                    self.on_alert(alert)
                except Exception:  # noqa: BLE001
                    pass

        self._expire_watchlist(record.timestamp)
        return alerts

    def _record_alert(self, alert: ThreatAlert) -> None:
        with self._lock:
            self._alert_log.append(alert)
            entry = self._watchlist.get(alert.src_ip)
            if entry is None:
                entry = WatchlistEntry(
                    ip=alert.src_ip,
                    last_seen=alert.timestamp,
                    highest_severity=alert.severity,
                    reasons=[alert.rule],
                    alert_count=1,
                )
            else:
                entry.last_seen = alert.timestamp
                entry.alert_count += 1
                if alert.rule not in entry.reasons:
                    entry.reasons.append(alert.rule)
                if _SEVERITY_RANK[alert.severity] > _SEVERITY_RANK[entry.highest_severity]:
                    entry.highest_severity = alert.severity
            self._watchlist[alert.src_ip] = entry

    def _expire_watchlist(self, now: float) -> None:
        ttl = self.config.watchlist_ttl_seconds
        with self._lock:
            expired = [ip for ip, e in self._watchlist.items() if now - e.last_seen > ttl]
            for ip in expired:
                del self._watchlist[ip]

    def watchlist_snapshot(self) -> List[WatchlistEntry]:
        with self._lock:
            entries = list(self._watchlist.values())
        entries.sort(key=lambda e: (_SEVERITY_RANK[e.highest_severity], e.last_seen), reverse=True)
        return entries

    def recent_alerts(self, limit: int = 50) -> List[ThreatAlert]:
        with self._lock:
            items = list(self._alert_log)
        return items[-limit:]

    def reset(self) -> None:
        self._syn_detector.reset()
        self._port_detector.reset()
        with self._lock:
            self._watchlist.clear()
            self._alert_log.clear()
