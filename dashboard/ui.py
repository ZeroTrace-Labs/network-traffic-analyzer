"""
dashboard/ui.py

Renders the live Rich dashboard: header, traffic stats, protocol ratios,
top hosts/talkers, a scrolling live packet stream, and the threat
watchlist/alerts panel. Rendering is pure — it only reads snapshots handed
to it and never touches the capture/analyzer threads directly, so a slow
render can never block packet capture.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import List, Optional

from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from config import DashboardConfig
from core.models import PacketRecord, Severity, StatsSnapshot, ThreatAlert, WatchlistEntry

_SEVERITY_STYLE = {
    Severity.LOW: "yellow",
    Severity.MEDIUM: "orange3",
    Severity.HIGH: "bold red",
}

_PROTOCOL_STYLE = {
    "TCP": "cyan",
    "UDP": "magenta",
    "ICMP": "green",
    "OTHER": "grey62",
}


def mask_ip(ip: str) -> str:
    """
    Produce a stable, non-reversible pseudonym for an IP address, so the
    dashboard can be safely screen-shared/recorded without exposing real
    addresses. Same input always maps to the same masked output within a
    process run, which keeps traffic patterns (e.g. "top talker") legible.
    """
    digest = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:8]
    return f"host-{digest}"


class Dashboard:
    def __init__(self, config: DashboardConfig, console: Optional[Console] = None) -> None:
        self.config = config
        self.console = console or Console()
        self.layout = self._build_layout()
        self.started_at = datetime.now()
        self.status_message = "Running"
        self.status_style = "green"

    # -- layout scaffolding ------------------------------------------------

    def _build_layout(self) -> Layout:
        layout = Layout(name="root")
        layout.split(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )
        layout["body"].split_row(
            Layout(name="left", ratio=2),
            Layout(name="right", ratio=3),
        )
        layout["left"].split(
            Layout(name="stats", ratio=2),
            Layout(name="hosts", ratio=3),
        )
        layout["right"].split(
            Layout(name="stream", ratio=3),
            Layout(name="threats", ratio=2),
        )
        return layout

    def _display_ip(self, ip: str) -> str:
        return mask_ip(ip) if self.config.mask_ips else ip

    # -- panel builders ------------------------------------------------

    def _header_panel(self) -> Panel:
        uptime = datetime.now() - self.started_at
        title = Text("NETWORK TRAFFIC ANALYZER", style="bold white on dark_blue")
        subtitle = Text(
            f"  live cyber dashboard  |  uptime {str(uptime).split('.')[0]}  |  status: ",
            style="grey70",
        )
        subtitle.append(self.status_message, style=self.status_style)
        return Panel(Group(Align.center(title), Align.center(subtitle)), border_style="blue")

    def _stats_panel(self, stats: StatsSnapshot) -> Panel:
        table = Table.grid(padding=(0, 2))
        table.add_column(style="grey70")
        table.add_column(justify="right", style="bold white")

        table.add_row("Total packets", f"{stats.total_packets:,}")
        table.add_row("Total bytes", f"{stats.total_bytes:,}")
        table.add_row("Packets/sec", f"{stats.packets_per_second:,.2f}")
        table.add_row("Bytes/sec", f"{stats.bytes_per_second:,.2f}")
        table.add_row("Avg packet size", f"{stats.average_packet_size:,.1f} B")

        ratio_table = Table(box=None, show_header=False, padding=(0, 1))
        ratio_table.add_column()
        ratio_table.add_column(justify="right")
        for proto in ("TCP", "UDP", "ICMP", "OTHER"):
            pct = stats.protocol_ratios.get(proto, 0.0)
            style = _PROTOCOL_STYLE.get(proto, "white")
            bar_len = int(pct / 5)
            bar = "█" * bar_len
            ratio_table.add_row(Text(proto, style=style), Text(f"{bar} {pct:5.1f}%", style=style))

        group = Group(table, Text(""), Text("Protocol mix", style="bold grey70"), ratio_table)
        return Panel(group, title="Traffic Statistics", border_style="cyan")

    def _hosts_panel(self, stats: StatsSnapshot) -> Panel:
        table = Table(box=None, expand=True)
        table.add_column("Top Hosts", style="white")
        table.add_column("Packets", justify="right", style="cyan")
        for ip, count in stats.top_hosts[: self.config.top_n_hosts]:
            table.add_row(self._display_ip(ip), f"{count:,}")

        table2 = Table(box=None, expand=True)
        table2.add_column("Top Talkers (bytes)", style="white")
        table2.add_column("Bytes", justify="right", style="magenta")
        for ip, count in stats.top_talkers[: self.config.top_n_hosts]:
            table2.add_row(self._display_ip(ip), f"{count:,}")

        return Panel(Group(table, Text(""), table2), title="Top Network Hosts", border_style="green")

    def _stream_panel(self, records: List[PacketRecord]) -> Panel:
        table = Table(box=None, expand=True)
        table.add_column("Time", style="grey62", width=8)
        table.add_column("Proto", width=6)
        table.add_column("Src", overflow="fold")
        table.add_column("Dst", overflow="fold")
        table.add_column("SPort", justify="right", width=6)
        table.add_column("DPort", justify="right", width=6)
        table.add_column("Size", justify="right", width=6)

        recent = records[-self.config.live_stream_rows :]
        for r in reversed(recent):
            ts = datetime.fromtimestamp(r.timestamp).strftime("%H:%M:%S")
            style = _PROTOCOL_STYLE.get(r.protocol.value, "white")
            table.add_row(
                ts,
                Text(r.protocol.value, style=style),
                self._display_ip(r.src_ip),
                self._display_ip(r.dst_ip),
                str(r.src_port) if r.src_port is not None else "-",
                str(r.dst_port) if r.dst_port is not None else "-",
                str(r.size),
            )

        if not recent:
            table.add_row("--", "--", "waiting for packets...", "", "", "", "")

        return Panel(table, title="Live Packet Stream", border_style="white")

    def _threats_panel(self, watchlist: List[WatchlistEntry], alerts: List[ThreatAlert]) -> Panel:
        wl_table = Table(box=None, expand=True)
        wl_table.add_column("Host", overflow="fold")
        wl_table.add_column("Severity", width=9)
        wl_table.add_column("Reasons", overflow="fold")
        wl_table.add_column("Alerts", justify="right", width=7)

        for entry in watchlist[: self.config.watchlist_rows]:
            style = _SEVERITY_STYLE.get(entry.highest_severity, "white")
            wl_table.add_row(
                self._display_ip(entry.ip),
                Text(entry.highest_severity.value, style=style),
                ", ".join(entry.reasons),
                str(entry.alert_count),
            )

        if not watchlist:
            wl_table.add_row("--", "--", "no active threats", "-")

        alert_lines = []
        for alert in reversed(alerts[-6:]):
            ts = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
            style = _SEVERITY_STYLE.get(alert.severity, "white")
            src = self._display_ip(alert.src_ip)
            alert_lines.append(Text(f"[{ts}] {alert.rule} ", style="grey70") + Text(f"{alert.severity.value}", style=style) + Text(f" — {src}", style="grey70"))

        if not alert_lines:
            alert_lines = [Text("No alerts yet.", style="grey50")]

        group = Group(
            Text("Threat Watchlist", style="bold grey70"),
            wl_table,
            Text(""),
            Text("Recent Alerts", style="bold grey70"),
            *alert_lines,
        )
        return Panel(group, title="Threat Detection", border_style="red")

    def _footer_panel(self, extra: str = "") -> Panel:
        text = Text("Press Ctrl+C to stop and export session data.", style="grey50")
        if extra:
            text.append("  |  " + extra, style="grey50")
        return Panel(Align.center(text), border_style="grey35")

    # -- public render entrypoint ------------------------------------------

    def render(
        self,
        stats: StatsSnapshot,
        live_records: List[PacketRecord],
        watchlist: List[WatchlistEntry],
        alerts: List[ThreatAlert],
        footer_extra: str = "",
    ) -> Layout:
        self.layout["header"].update(self._header_panel())
        self.layout["stats"].update(self._stats_panel(stats))
        self.layout["hosts"].update(self._hosts_panel(stats))
        self.layout["stream"].update(self._stream_panel(live_records))
        self.layout["threats"].update(self._threats_panel(watchlist, alerts))
        self.layout["footer"].update(self._footer_panel(footer_extra))
        return self.layout

    def make_live(self) -> Live:
        return Live(
            self.layout,
            console=self.console,
            refresh_per_second=self.config.refresh_per_second,
            screen=True,
        )
