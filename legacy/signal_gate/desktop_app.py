#!/usr/bin/env python3
"""Local read-only desktop viewer for Signal Gate JSONL analysis."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from queue import Empty, Queue
import tempfile
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from signal_gate import InputError, analyze, read_events
from tool_api import ToolError, ToolService
from ollama_chat import OllamaDemoError, chat_once


class SignalGateApp(tk.Tk):
    def __init__(self, initial_file: Path | None = None) -> None:
        super().__init__()
        self.title("Signal Gate — Defensive Event Analysis")
        self.geometry("1100x690")
        self.minsize(760, 460)

        self.file_path: Path | None = None
        self.report: dict | None = None
        self.tool_service: ToolService | None = None
        self.findings: list[dict] = []
        self.result_queue: Queue[tuple[dict | None, Exception | None]] = Queue()
        self.ollama_result_queue: Queue[tuple[dict | None, Exception | None]] = Queue()
        self.path_text = tk.StringVar(value="Choose a normalized JSONL file to begin.")
        self.status_text = tk.StringVar(value="Ready. Analysis stays on this computer.")
        self.demo_finding_id = tk.StringVar()
        self.demo_request_number = 0
        self.ollama_model = tk.StringVar(value="llama3.2")
        self.ollama_status = tk.StringVar(value="Analyze a file before asking the local model.")

        self._build_ui()
        self.bind("<Control-o>", lambda _event: self.choose_file())
        self.bind("<Control-s>", lambda _event: self.export_report())
        self.bind("<F5>", lambda _event: self.run_analysis())
        if initial_file is not None:
            self._set_file(initial_file)
            self.after(100, self.run_analysis)

    def _build_ui(self) -> None:
        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)

        ttk.Label(frame, text="Signal Gate", font=("TkDefaultFont", 17, "bold")).grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            frame,
            text="Review normalized security events locally. No live connectors or response actions.",
        ).grid(row=1, column=0, sticky="w", pady=(2, 12))

        controls = ttk.Frame(frame)
        controls.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        controls.columnconfigure(0, weight=1)
        ttk.Entry(controls, textvariable=self.path_text, state="readonly").grid(
            row=0, column=0, sticky="ew", padx=(0, 8)
        )
        self.choose_button = ttk.Button(controls, text="Choose JSONL…", command=self.choose_file)
        self.choose_button.grid(row=0, column=1, padx=(0, 6))
        self.sample_button = ttk.Button(controls, text="Load sample", command=self.load_sample)
        self.sample_button.grid(row=0, column=2, padx=(0, 6))
        self.analyze_button = ttk.Button(controls, text="Analyze", command=self.run_analysis,
                                         state="disabled")
        self.analyze_button.grid(row=0, column=3, padx=(0, 6))
        self.export_button = ttk.Button(controls, text="Export JSON…",
                                        command=self.export_report, state="disabled")
        self.export_button.grid(row=0, column=4)

        notebook = ttk.Notebook(frame)
        notebook.grid(row=3, column=0, sticky="nsew")
        explorer_tab = ttk.Frame(notebook)
        demo_tab = ttk.Frame(notebook, padding=10)
        ollama_tab = ttk.Frame(notebook, padding=10)
        notebook.add(explorer_tab, text="Findings explorer")
        notebook.add(demo_tab, text="LLM tool demo")
        notebook.add(ollama_tab, text="Local Ollama (optional)")

        panes = ttk.Panedwindow(explorer_tab, orient="horizontal")
        panes.pack(fill="both", expand=True)

        list_frame = ttk.Frame(panes)
        list_frame.rowconfigure(1, weight=1)
        list_frame.columnconfigure(0, weight=1)
        ttk.Label(list_frame, text="Findings", font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 6)
        )
        self.table = ttk.Treeview(
            list_frame,
            columns=("priority", "label", "start"),
            show="headings",
            selectmode="browse",
        )
        self.table.heading("priority", text="Priority")
        self.table.heading("label", text="Finding")
        self.table.heading("start", text="Start (UTC)")
        self.table.column("priority", width=72, minwidth=65, stretch=False)
        self.table.column("label", width=300, minwidth=180)
        self.table.column("start", width=154, minwidth=145, stretch=False)
        self.table.grid(row=1, column=0, sticky="nsew")
        list_scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.table.yview)
        list_scroll.grid(row=1, column=1, sticky="ns")
        self.table.configure(yscrollcommand=list_scroll.set)
        self.table.bind("<<TreeviewSelect>>", self._show_selected)
        panes.add(list_frame, weight=3)

        detail_frame = ttk.Frame(panes)
        detail_frame.rowconfigure(1, weight=1)
        detail_frame.columnconfigure(0, weight=1)
        ttk.Label(detail_frame, text="Details and evidence",
                  font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 6)
        )
        self.details = tk.Text(detail_frame, wrap="word", state="disabled", font=("TkFixedFont", 10))
        self.details.grid(row=1, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(detail_frame, orient="vertical", command=self.details.yview)
        detail_scroll.grid(row=1, column=1, sticky="ns")
        self.details.configure(yscrollcommand=detail_scroll.set)
        panes.add(detail_frame, weight=4)

        demo_tab.columnconfigure(0, weight=1)
        demo_tab.rowconfigure(4, weight=1)
        ttk.Label(
            demo_tab,
            text="Simulated LLM tool calls against the loaded local report. No Ollama connection.",
        ).grid(row=0, column=0, sticky="w", pady=(0, 10))
        demo_controls = ttk.Frame(demo_tab)
        demo_controls.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(demo_controls, text="Finding ID:").pack(side="left", padx=(0, 6))
        self.demo_finding_box = ttk.Combobox(
            demo_controls, textvariable=self.demo_finding_id,
            state="disabled", width=20,
        )
        self.demo_finding_box.pack(side="left", padx=(0, 10))
        self.demo_list_button = ttk.Button(
            demo_controls, text="List findings",
            command=lambda: self._demo_call("signal_gate_list_findings", {}), state="disabled",
        )
        self.demo_list_button.pack(side="left", padx=(0, 6))
        self.demo_get_button = ttk.Button(
            demo_controls, text="Get finding", command=self._demo_get_finding, state="disabled",
        )
        self.demo_get_button.pack(side="left", padx=(0, 6))
        self.demo_evidence_button = ttk.Button(
            demo_controls, text="Get evidence", command=self._demo_get_evidence, state="disabled",
        )
        self.demo_evidence_button.pack(side="left")

        ttk.Label(demo_tab, text="JSON request").grid(row=2, column=0, sticky="w")
        self.demo_request = tk.Text(
            demo_tab, wrap="word", state="disabled", height=5, font=("TkFixedFont", 10),
        )
        self.demo_request.grid(row=3, column=0, sticky="ew", pady=(4, 0))
        demo_response_frame = ttk.Frame(demo_tab)
        demo_response_frame.grid(row=4, column=0, sticky="nsew")
        demo_response_frame.columnconfigure(0, weight=1)
        demo_response_frame.rowconfigure(1, weight=1)
        ttk.Label(demo_response_frame, text="JSON response").grid(
            row=0, column=0, sticky="w", pady=(8, 4)
        )
        self.demo_response = tk.Text(
            demo_response_frame, wrap="word", state="disabled", font=("TkFixedFont", 10),
        )
        self.demo_response.grid(row=1, column=0, sticky="nsew")
        demo_scroll = ttk.Scrollbar(
            demo_response_frame, orient="vertical", command=self.demo_response.yview,
        )
        demo_scroll.grid(row=1, column=1, sticky="ns")
        self.demo_response.configure(yscrollcommand=demo_scroll.set)

        ollama_tab.columnconfigure(0, weight=1)
        ollama_tab.rowconfigure(4, weight=1)
        ttk.Label(
            ollama_tab,
            text="On Ask, connect only to a local Ollama server at 127.0.0.1:11434. "
                 "The model may call the loaded report's read-only tools.",
            wraplength=900,
        ).grid(row=0, column=0, sticky="ew", pady=(0, 10))
        model_controls = ttk.Frame(ollama_tab)
        model_controls.grid(row=1, column=0, sticky="ew")
        ttk.Label(model_controls, text="Installed model:").pack(side="left", padx=(0, 6))
        ttk.Entry(model_controls, textvariable=self.ollama_model, width=28).pack(
            side="left", padx=(0, 12)
        )
        self.ollama_ask_button = ttk.Button(
            model_controls, text="Ask local Ollama", command=self.ask_ollama, state="disabled",
        )
        self.ollama_ask_button.pack(side="left")
        ttk.Label(ollama_tab, text="Question").grid(
            row=2, column=0, sticky="w", pady=(12, 3)
        )
        self.ollama_question = tk.Text(
            ollama_tab, height=4, wrap="word", font=("TkDefaultFont", 10),
        )
        self.ollama_question.grid(row=3, column=0, sticky="ew")
        self.ollama_question.insert(
            "1.0", "Which findings should an analyst review first? Cite source event IDs "
                   "and explain the uncertainty."
        )
        ollama_output_frame = ttk.Frame(ollama_tab)
        ollama_output_frame.grid(row=4, column=0, sticky="nsew", pady=(12, 0))
        ollama_output_frame.columnconfigure(0, weight=1)
        ollama_output_frame.rowconfigure(1, weight=1)
        ttk.Label(ollama_output_frame, text="Model answer and observed tool calls").grid(
            row=0, column=0, sticky="w", pady=(0, 3)
        )
        self.ollama_output = tk.Text(
            ollama_output_frame, wrap="word", state="disabled", font=("TkFixedFont", 10),
        )
        self.ollama_output.grid(row=1, column=0, sticky="nsew")
        ollama_scroll = ttk.Scrollbar(
            ollama_output_frame, orient="vertical", command=self.ollama_output.yview,
        )
        ollama_scroll.grid(row=1, column=1, sticky="ns")
        self.ollama_output.configure(yscrollcommand=ollama_scroll.set)
        ttk.Label(ollama_tab, textvariable=self.ollama_status).grid(
            row=5, column=0, sticky="w", pady=(8, 0)
        )

        ttk.Label(frame, textvariable=self.status_text, anchor="w").grid(
            row=4, column=0, sticky="ew", pady=(10, 0)
        )
        self._set_details(
            "Choose a normalized JSONL file, then select Analyze.\n\n"
            "The bundled sample can be opened with Load sample. Findings are analyst leads, "
            "not proof of AI use or malicious intent."
        )
        self._set_text(self.demo_request, "Analyze a file, then choose a tool call above.")
        self._set_text(self.demo_response, "The local tool response will appear here.")
        self._set_text(self.ollama_output, "No local model request has been made.")

    @staticmethod
    def _set_text(widget: tk.Text, value: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def _set_details(self, value: str) -> None:
        self._set_text(self.details, value)

    def _clear_results(self) -> None:
        self.report = None
        self.tool_service = None
        self.findings = []
        self.table.delete(*self.table.get_children())
        self.export_button.configure(state="disabled")
        self._set_details("Run analysis to see findings and exact source event references.")
        self.demo_finding_box.configure(state="disabled", values=())
        self.demo_finding_id.set("")
        self.demo_list_button.configure(state="disabled")
        self.demo_get_button.configure(state="disabled")
        self.demo_evidence_button.configure(state="disabled")
        self._set_text(self.demo_request, "Analyze a file to enable the tool demo.")
        self._set_text(self.demo_response, "")
        self.ollama_ask_button.configure(state="disabled")
        self.ollama_status.set("Analyze a file before asking the local model.")
        self._set_text(self.ollama_output, "No local model request has been made.")

    def _set_file(self, path: Path) -> None:
        self.file_path = path
        self.path_text.set(str(path))
        self._clear_results()
        self.analyze_button.configure(state="normal")
        self.status_text.set("File selected. Choose Analyze.")

    def choose_file(self) -> None:
        if str(self.choose_button.cget("state")) == "disabled":
            return
        selected = filedialog.askopenfilename(
            parent=self,
            title="Choose normalized security events",
            filetypes=[("JSON Lines", "*.jsonl"), ("All files", "*")],
        )
        if selected:
            self._set_file(Path(selected))

    def load_sample(self) -> None:
        if str(self.sample_button.cget("state")) == "disabled":
            return
        sample = Path(__file__).with_name("sample_events.jsonl")
        if not sample.is_file():
            messagebox.showerror("Sample unavailable", f"Could not find {sample}", parent=self)
            return
        self._set_file(sample)
        self.run_analysis()

    def run_analysis(self) -> None:
        if self.file_path is None or str(self.analyze_button.cget("state")) == "disabled":
            return
        self._clear_results()
        self.choose_button.configure(state="disabled")
        self.sample_button.configure(state="disabled")
        self.analyze_button.configure(state="disabled")
        self.status_text.set("Analyzing file locally…")
        selected = self.file_path

        def worker() -> None:
            try:
                result = analyze(read_events(selected))
                self.result_queue.put((result, None))
            except (InputError, OSError, ValueError) as exc:
                self.result_queue.put((None, exc))
            except Exception as exc:  # Keep the desktop app responsive on an unexpected error.
                self.result_queue.put((None, exc))

        Thread(target=worker, daemon=True).start()
        self.after(100, self._poll_result)

    def _poll_result(self) -> None:
        try:
            report, error = self.result_queue.get_nowait()
        except Empty:
            self.after(100, self._poll_result)
            return
        self.choose_button.configure(state="normal")
        self.sample_button.configure(state="normal")
        self.analyze_button.configure(state="normal")
        if error is not None:
            self.status_text.set("Analysis failed. Check the file and try again.")
            self._set_details("No report was created.\n\n" + str(error))
            messagebox.showerror("Could not analyze file", str(error), parent=self)
            return
        assert report is not None
        self.report = report
        self.tool_service = ToolService(report)
        self.findings = report["findings"]
        for index, finding in enumerate(self.findings):
            self.table.insert("", "end", iid=str(index), values=(
                finding["review_priority"].title(), finding["label"], finding["start"]
            ))
        self.export_button.configure(state="normal")
        self.ollama_ask_button.configure(state="normal")
        self.ollama_status.set("Ready. Ask sends the question to local Ollama only.")
        self.demo_list_button.configure(state="normal")
        finding_ids = [finding["finding_id"] for finding in self.findings]
        self.demo_finding_box.configure(
            state="readonly" if finding_ids else "disabled", values=finding_ids,
        )
        self.demo_get_button.configure(state="normal" if finding_ids else "disabled")
        self.demo_evidence_button.configure(state="normal" if finding_ids else "disabled")
        if finding_ids:
            self.demo_finding_id.set(finding_ids[0])
        count = len(self.findings)
        self.status_text.set(
            f"Analyzed {report['events_processed']} events. "
            f"{count} finding{'s' if count != 1 else ''}. "
            f"{len(report['coverage_warnings'])} coverage warning(s)."
        )
        overview = [
            f"Events processed: {report['events_processed']}",
            f"Findings: {count}",
            "",
            "Event types:",
        ]
        overview += [f"  {kind}: {amount}" for kind, amount in report["event_type_counts"].items()]
        overview += ["", "Coverage:"]
        overview += report["coverage_warnings"] or ["All supported event types were supplied."]
        overview += ["", "Zero findings does not establish a clean environment."]
        self._set_details("\n".join(overview))
        if self.findings:
            first = self.table.get_children()[0]
            self.table.selection_set(first)
            self.table.focus(first)
        self._demo_call("signal_gate_list_findings", {})

    def _show_selected(self, _event: object = None) -> None:
        selection = self.table.selection()
        if not selection or not self.findings:
            return
        finding = self.findings[int(selection[0])]
        sections = [
            finding["label"],
            f"Finding ID: {finding['finding_id']}",
            f"Rule: {finding['rule_id']}",
            f"Review priority: {finding['review_priority']}",
            f"Time (UTC): {finding['start']} to {finding['end']}",
            "",
            finding["summary"],
            "",
            "Review note:",
            finding["caveat"],
            "",
            "Entities (untrusted log values):",
            json.dumps(finding["entities"], indent=2, ensure_ascii=False),
            "",
            "Evidence (source event references):",
        ]
        for evidence in finding["evidence"]:
            sections.append(json.dumps(evidence, indent=2, ensure_ascii=False))
        self._set_details("\n".join(sections))
        self.demo_finding_id.set(finding["finding_id"])

    def _demo_call(self, tool: str, args: dict) -> None:
        if self.tool_service is None:
            return
        self.demo_request_number += 1
        request = {"id": f"demo-{self.demo_request_number}", "tool": tool, "args": args}
        try:
            result = self.tool_service.dispatch(tool, args)
            response = {"id": request["id"], "ok": True, "result": result}
        except ToolError as exc:
            response = {
                "id": request["id"], "ok": False,
                "error": {"code": exc.code, "message": str(exc)},
            }
        self._set_text(self.demo_request, json.dumps(request, indent=2, ensure_ascii=False))
        self._set_text(self.demo_response, json.dumps(response, indent=2, ensure_ascii=False))

    def _demo_get_finding(self) -> None:
        finding_id = self.demo_finding_id.get()
        if finding_id:
            self._demo_call("signal_gate_get_finding", {"finding_id": finding_id})

    def _demo_get_evidence(self) -> None:
        finding_id = self.demo_finding_id.get()
        for finding in self.findings:
            if finding["finding_id"] == finding_id:
                self._demo_call("signal_gate_get_evidence", {
                    "event_ids": finding["evidence_event_ids"],
                })
                break

    def ask_ollama(self) -> None:
        if self.tool_service is None or str(self.ollama_ask_button.cget("state")) == "disabled":
            return
        model = self.ollama_model.get().strip()
        question = self.ollama_question.get("1.0", "end").strip()
        if not model or not question:
            messagebox.showerror("Missing input", "Enter an installed model and a question.", parent=self)
            return
        if len(model) > 128 or len(question) > 4000:
            messagebox.showerror(
                "Input too long", "Model names are limited to 128 characters and questions to 4000.",
                parent=self,
            )
            return
        service = self.tool_service
        self.ollama_ask_button.configure(state="disabled")
        self.choose_button.configure(state="disabled")
        self.sample_button.configure(state="disabled")
        self.analyze_button.configure(state="disabled")
        self.ollama_status.set("Waiting for local Ollama…")
        self._set_text(self.ollama_output, "The local model is answering. Tool calls will appear here.")

        def worker() -> None:
            try:
                result = chat_once(model, question, service)
                self.ollama_result_queue.put((result, None))
            except (OllamaDemoError, OSError, ValueError) as exc:
                self.ollama_result_queue.put((None, exc))
            except Exception as exc:
                self.ollama_result_queue.put((None, exc))

        Thread(target=worker, daemon=True).start()
        self.after(100, self._poll_ollama_result)

    def _poll_ollama_result(self) -> None:
        try:
            result, error = self.ollama_result_queue.get_nowait()
        except Empty:
            self.after(100, self._poll_ollama_result)
            return
        self.ollama_ask_button.configure(state="normal")
        self.choose_button.configure(state="normal")
        self.sample_button.configure(state="normal")
        self.analyze_button.configure(state="normal")
        if error is not None:
            self.ollama_status.set("Local model request failed. The tool demo is still available.")
            self._set_text(self.ollama_output, str(error))
            messagebox.showerror("Local Ollama unavailable", str(error), parent=self)
            return
        assert result is not None
        tool_calls = result["tool_calls"]
        sections = [
            "MODEL ANSWER (verify against evidence)",
            result["answer"],
            "",
            f"MODEL: {result['model']}",
            f"READ-ONLY TOOL CALLS: {len(tool_calls)}",
        ]
        for index, call in enumerate(tool_calls, 1):
            sections += ["", f"Tool call {index}:", json.dumps(call, indent=2, ensure_ascii=False)]
        self._set_text(self.ollama_output, "\n".join(sections))
        self.ollama_status.set(
            f"Local model answered. {len(tool_calls)} read-only tool call(s) observed."
        )

    def export_report(self) -> None:
        if self.report is None:
            return
        selected = filedialog.asksaveasfilename(
            parent=self,
            title="Export Signal Gate report",
            defaultextension=".json",
            initialfile="signal_gate_report.json",
            filetypes=[("JSON", "*.json"), ("All files", "*")],
            confirmoverwrite=True,
        )
        if not selected:
            return
        destination = Path(selected)
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=destination.parent,
                prefix=".signal_gate_", suffix=".tmp", delete=False,
            ) as stream:
                temp_path = Path(stream.name)
                json.dump(self.report, stream, indent=2, ensure_ascii=False, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, destination)
        except OSError as exc:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            messagebox.showerror("Could not export report", str(exc), parent=self)
            return
        self.status_text.set(f"Report exported to {destination}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", nargs="?", type=Path,
                        help="Optional normalized JSONL file to analyze on launch")
    args = parser.parse_args()
    SignalGateApp(args.events).mainloop()


if __name__ == "__main__":
    main()
