#!/usr/bin/env python3
"""Local synthetic BoundaryWatch analyst walkthrough.

This GUI reads bundled fixtures and a local SQLite store. It never scans,
opens a network connection, changes a connector, or performs containment.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from .core import BoundaryWatch, BoundaryWatchError


FIXTURE = Path(__file__).with_name("demo_snapshots.json")
DEFAULT_DB = Path(__file__).with_name("data") / "demo.sqlite"
LANE = "synthetic"
RECORD_TABS = {
    "AI assets": {"asset"},
    "Exposure": {"listener"},
    "MCP tools": {"mcp_tool"},
    "Connectors": {"connector"},
}
PHASES = (
    ("Observe", "Read supplied inventory, observed records, and source coverage."),
    ("Protect", "Compare listeners, tools, connectors, and ownership with approved policy."),
    ("Detect", "Open cited drift findings and check the original records."),
    ("Respond", "Route a scoped proposal to an authorized operator outside this app."),
    ("Recover", "Verify the approved change and renewed healthy source coverage."),
)


def _pretty(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


def _source_line(record: dict[str, Any]) -> str:
    return (
        f"{record.get('record_id', '?')}  ·  {record.get('asset_id', '?')}"
        f"  ·  {record.get('record_type', '?')}\n"
        f"  Supplied source: {record.get('source_ref', '?')}\n"
        f"  Supplied SHA-256: {record.get('source_record_sha256', '?')}\n"
        f"  Data: {_pretty({key: value for key, value in record.items() if key not in {'source_record_sha256', 'source_ref', 'provenance_status'}})}"
    )


def _records(snapshot: dict | None, kinds: set[str]) -> list[dict]:
    if not isinstance(snapshot, dict):
        return []
    return [
        record for record in snapshot.get("records", [])
        if isinstance(record, dict) and record.get("record_type") in kinds
    ]


def _inventory_text(inventory: dict | None, observed: dict | None,
                    kinds: set[str], label: str) -> str:
    lines = [
        f"{label.upper()}  ·  SYNTHETIC, SOURCE-SUPPLIED RECORDS",
        "",
        "Approved inventory:",
        f"  Snapshot: {(inventory or {}).get('snapshot_id', 'unknown')}",
    ]
    approved = _records(inventory, kinds)
    if approved:
        for record in approved:
            lines += ["", _source_line(record)]
    else:
        lines.append("  No matching inventory record was supplied.")
    lines += [
        "", "Observed export:",
        f"  Snapshot: {(observed or {}).get('snapshot_id', 'unknown')}",
    ]
    seen = _records(observed, kinds)
    if seen:
        for record in seen:
            lines += ["", _source_line(record)]
    else:
        lines.append("  No matching observed record was supplied.")
    lines += [
        "", "The snapshot digest checks internal consistency only. Confirm the",
        "original system record, asset ownership, and change context before action.",
    ]
    return "\n".join(lines)


def _coverage_text(coverage: dict) -> str:
    lines = [
        "COVERAGE  ·  SYNTHETIC, UNVERIFIED HEARTBEATS",
        f"Reported status: {coverage.get('status', 'unknown')}",
        f"Inventory snapshot: {coverage.get('inventory_snapshot_id', 'none')}",
        f"Observed snapshot: {coverage.get('observed_snapshot_id', 'none')}",
        coverage.get("note", ""),
        "",
        "Expected feeds and supplied heartbeats:",
    ]
    feeds = coverage.get("expected_feeds") or []
    if not feeds:
        lines.append("  No expected feed record was supplied; coverage is unknown.")
    for feed in feeds:
        if not isinstance(feed, dict):
            continue
        lines += [
            f"  {feed.get('asset_id', '?')} / {feed.get('feed_id', '?')}: "
            f"{feed.get('state', 'unknown')}",
            f"    Expected interval: {feed.get('expected_interval_seconds', '?')} s",
            f"    Supplied last seen: {feed.get('last_seen_at') or 'none'}",
            f"    Evidence IDs: {feed.get('expected_record_id', '?')} / "
            f"{feed.get('reported_record_id') or 'none'}",
        ]
    lines += [
        "", "A reported-current heartbeat does not prove complete collection.",
        "Missing or stale evidence is a visibility gap, never a safety verdict.",
    ]
    return "\n".join(lines)


def _finding_text(finding: dict | None, posture: dict) -> str:
    lines = [
        "FINDING EVIDENCE  ·  ANALYST REVIEW",
        "Source-supplied records are unverified. No scan or response ran.",
        "",
    ]
    if not finding:
        lines += [
            "Select a finding on the left. No rule hit in the supplied records",
            "would not establish that a live environment is safe.",
        ]
        return "\n".join(lines)
    lines += [
        f"Finding: {finding.get('title', '?')}",
        f"Rule/version: {finding.get('rule_id', '?')} / "
        f"{finding.get('rule_version', '?')}",
        f"Priority: {finding.get('review_priority', '?')}",
        f"Asset: {finding.get('asset_id', '?')}",
        f"Observed snapshot: {finding.get('observed_snapshot_id', '?')}",
        f"Inventory snapshot: {finding.get('inventory_snapshot_id') or 'none'}",
        f"Summary: {finding.get('summary', '')}",
        f"Caveat: {finding.get('caveat', '')}",
        "",
        "Cited supplied records:",
    ]
    for ref in finding.get("evidence") or []:
        if isinstance(ref, dict):
            lines += [
                f"  {ref.get('record_id', '?')}  ·  {ref.get('record_type', '?')}",
                f"    source_ref={ref.get('source_ref', '?')}",
                f"    source_record_sha256={ref.get('source_record_sha256', '?')}",
                f"    provenance={ref.get('provenance_status', '?')}",
            ]
    lines += [
        "",
        f"Current supplied posture state: {posture.get('status', 'unknown')}",
        "The finding does not prove exploitation, an AI adversary, or ARTEX.",
        "Review the exact source records and approved change before responding.",
    ]
    return "\n".join(lines)


class BoundaryWatchDemo(tk.Tk):
    def __init__(self, db_path: Path) -> None:
        super().__init__()
        self.title("CyberSentinel BoundaryWatch  ·  Synthetic Demo")
        self.geometry("1180x800")
        self.minsize(980, 650)
        self.store = BoundaryWatch(db_path, security_domain="local-demo")
        self.case_ids: list[str] = []
        self.selected_id: str | None = None
        self.status_text = tk.StringVar(value="LOCAL DEMO  ·  No live feeds")
        self.notice_text = tk.StringVar(value="Select a finding to inspect its exact supplied evidence.")
        self._build()
        self.refresh()

    def _build(self) -> None:
        outer = ttk.Frame(self, padding=14)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="CyberSentinel BoundaryWatch",
                  font=("TkDefaultFont", 18, "bold")).pack(anchor="w")
        ttk.Label(
            outer, text="SYNTHETIC SNAPSHOTS  ·  PASSIVE INVENTORY  ·  "
            "UNVERIFIED SOURCES  ·  NO SCAN OR RESPONSE",
            foreground="#a15300",
        ).pack(anchor="w", pady=(2, 10))
        buttons = ttk.Frame(outer)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Load synthetic snapshots",
                   command=self.load_synthetic).pack(side="left")
        ttk.Button(buttons, text="Refresh", command=self.refresh).pack(side="left", padx=8)
        ttk.Label(buttons, textvariable=self.status_text).pack(side="left", padx=18)

        body = ttk.Panedwindow(outer, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(12, 8))
        left = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=1)
        body.add(right, weight=2)
        ttk.Label(left, text="Posture leads", font=("TkDefaultFont", 11, "bold")).pack(anchor="w")
        self.tree = ttk.Treeview(
            left, columns=("priority", "rule", "asset"), show="headings",
            selectmode="browse",
        )
        for key, label, width in (
            ("priority", "Priority", 70), ("rule", "Rule", 200), ("asset", "Asset", 150)
        ):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=(key == "asset"))
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True, pady=(5, 0))
        scroll.pack(side="right", fill="y", pady=(5, 0))
        self.tree.bind("<<TreeviewSelect>>", self._select)

        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        self.views: dict[str, tk.Text] = {}
        for name in ("Mission", "AI assets", "Exposure", "MCP tools",
                     "Connectors", "Coverage", "Evidence"):
            frame = ttk.Frame(self.tabs)
            self.tabs.add(frame, text=name)
            view = tk.Text(frame, wrap="word", font=("DejaVu Sans Mono", 9),
                           relief="flat", padx=10, pady=10)
            bar = ttk.Scrollbar(frame, orient="vertical", command=view.yview)
            view.configure(yscrollcommand=bar.set)
            view.pack(side="left", fill="both", expand=True)
            bar.pack(side="right", fill="y")
            view.configure(state="disabled")
            self.views[name] = view
        ttk.Label(outer, textvariable=self.notice_text).pack(anchor="w")

    def _set_text(self, name: str, value: str) -> None:
        view = self.views[name]
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", value)
        view.configure(state="disabled")

    def load_synthetic(self) -> None:
        try:
            fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
            if type(fixture) is not dict or set(fixture) != {"inventory", "observed"}:
                raise ValueError("Fixture must contain inventory and observed snapshots")
            results = []
            for name in ("inventory", "observed"):
                item = fixture[name]
                if type(item) is not dict or set(item) != {"manifest", "records"}:
                    raise ValueError(f"{name} snapshot does not match the fixture contract")
                results.append(self.store.ingest_snapshot(
                    item["manifest"], item["records"], authority="demo",
                ))
        except (OSError, UnicodeError, ValueError, BoundaryWatchError) as exc:
            messagebox.showerror("Synthetic import failed", str(exc), parent=self)
            return
        self.refresh()
        accepted = sum(item["accepted"] for item in results)
        duplicates = sum(bool(item["idempotent_replay"]) for item in results)
        self.notice_text.set(
            f"Synthetic snapshots loaded locally: {accepted} record(s) accepted, "
            f"{duplicates} snapshot replay(s). No live source was contacted."
        )
        self.tabs.select(0)

    def refresh(self) -> None:
        try:
            listing = self.store.list_findings(lane=LANE, limit=100)
            posture = self.store.get_posture(lane=LANE)
            coverage = self.store.get_coverage(lane=LANE)
            snapshots = self.store.list_snapshots(lane=LANE, limit=20)["snapshots"]
            inventory_id = posture.get("inventory_snapshot_id")
            observed_id = posture.get("observed_snapshot_id")
            inventory = self.store.get_snapshot(inventory_id) if inventory_id else None
            observed = self.store.get_snapshot(observed_id) if observed_id else None
        except BoundaryWatchError as exc:
            messagebox.showerror("BoundaryWatch read failed", str(exc), parent=self)
            return

        previous = self.selected_id
        prior_rows = self.tree.get_children()
        if prior_rows:
            self.tree.delete(*prior_rows)
        findings = listing.get("findings") or []
        self.case_ids = []
        for item in findings:
            if not isinstance(item, dict):
                continue
            finding_id = item["finding_id"]
            self.case_ids.append(finding_id)
            self.tree.insert("", "end", iid=finding_id, values=(
                item.get("review_priority", "?"), item.get("rule_id", "?"),
                item.get("asset_id", "?"),
            ))
        selected = previous if previous in self.case_ids else (
            self.case_ids[0] if self.case_ids else None
        )
        self.selected_id = selected
        if selected:
            self.tree.selection_set(selected)
            self.tree.focus(selected)
        self.status_text.set(
            f"LOCAL DEMO  ·  {listing.get('total', 0)} lead(s)  ·  "
            f"coverage {coverage.get('status', 'unknown')}"
        )

        mission = [
            "MISSION VIEW  ·  SYNTHETIC TRAINING",
            "",
            "BoundaryWatch checks whether AI-stack posture reported by a",
            "source differs from an approved inventory. It does not run",
            "ScopeSentry, AI-Infra-Guard, a scanner, or a response action.",
            "",
            f"Security domain: {posture.get('security_domain', 'unknown')}",
            f"Lane: {posture.get('lane', LANE)}",
            f"Posture state: {posture.get('status', 'unknown')}",
            f"Active finding count: {posture.get('active_findings', 0)}",
            f"Priority counts: {_pretty(posture.get('priority_counts', {}))}",
            f"Coverage state: {coverage.get('status', 'unknown')}",
            f"Inventory snapshot: {inventory_id or 'none'}",
            f"Observed snapshot: {observed_id or 'none'}",
            "",
            "Defender process:",
        ]
        mission += [f"  {step}: {explanation}" for step, explanation in PHASES]
        mission += [
            "", "Supplied snapshots:",
            *[f"  {row.get('snapshot_id', '?')} · {row.get('source_kind', '?')} · "
              f"{row.get('record_count', '?')} record(s)" for row in snapshots],
            "", "No model or local GUI control can launch a scan, change a",
            "permission, approve a response, or attest recovery.",
        ]
        self._set_text("Mission", "\n".join(mission))
        for tab, kinds in RECORD_TABS.items():
            self._set_text(tab, _inventory_text(inventory, observed, kinds, tab))
        self._set_text("Coverage", _coverage_text(coverage))
        self._render_selected(posture)

    def _select(self, _event: object) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        self.selected_id = selected[0]
        try:
            posture = self.store.get_posture(lane=LANE)
        except BoundaryWatchError:
            return
        self._render_selected(posture)

    def _render_selected(self, posture: dict) -> None:
        finding = None
        if self.selected_id:
            try:
                finding = self.store.get_finding(self.selected_id)
            except BoundaryWatchError as exc:
                self.notice_text.set(f"Finding read failed: {exc}")
        self._set_text("Evidence", _finding_text(finding, posture))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB,
                        help="Local synthetic SQLite database path")
    args = parser.parse_args()
    app = BoundaryWatchDemo(args.db)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
