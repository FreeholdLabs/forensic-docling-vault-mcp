#!/usr/bin/env python3
"""
forensic-docling-vault-mcp — Air-gapped document intake & contract redline MCP server:
  1. Pinned SHA-256 weight pre-seeder & `HF_HUB_OFFLINE=1` air-gap environment verifier for
     offline Docling / OCR / VLM pipelines (zero unexpected runtime downloads).
  2. Deterministic Clause- & Table-Cell Contract Redline Differ flagging silent numeric,
     currency, liability-cap, notice-period, jurisdiction, and obligation-verb flips.
  3. SEP-1865 Forensic Contract Redline HUD (`ui://forensic-docling/redline-hud.html`).

By FreeholdLabs (https://github.com/FreeholdLabs) | MIT Licence
Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import http.server
import json
import os
import re
import socketserver
import sys
import threading
from typing import Any

SERVER_NAME = "forensic-docling-vault-mcp"
SERVER_VERSION = "1.0.0"
HUD_URI = "ui://forensic-docling/redline-hud.html"
HUD_MIME = "text/html;profile=mcp-app"

REQUIRED_AIRGAP_ENV: dict[str, str] = {
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
    "HF_HUB_DISABLE_TELEMETRY": "1",
    "DO_NOT_TRACK": "1",
}

CLAUSE_HEADING_RE = re.compile(
    r"^\s*(?:Clause|Section|Article|Schedule)?\s*(\d+(?:\.\d+)*(?:\([a-z0-9]+\))?)\s*[:.\-–]?\s*(.*)$",
    re.IGNORECASE,
)
CURRENCY_NUM_RE = re.compile(r"(?:£|\$|€|GBP|USD|EUR)\s?\d[\d,]*(?:\.\d+)?|\b\d+(?:\.\d+)?\s?%|\b\d+\s+(?:days?|months?|years?)\b", re.IGNORECASE)
MODAL_FLIP_PAIRS = [
    ("shall not", "may"),
    ("shall not", "shall"),
    ("must not", "may"),
    ("unlimited", "capped"),
    ("exclusive", "non-exclusive"),
    ("england and wales", "delaware"),
]
HIGH_RISK_LEGAL_TERMS = re.compile(
    r"\b(liability|indemnif\w*|cap|termination|notice|governing\s+law|jurisdiction|intellectual\s+property|confidential\w*|warranty|data\s+protection)\b",
    re.IGNORECASE,
)

INLINE_HUD_META: dict[str, Any] = {
    "ui": {"resourceUri": HUD_URI, "visibility": ["model", "app"]},
    "ui/resourceUri": HUD_URI,
}

PANE_HUD_META: dict[str, Any] = {
    "ui": {"resourceUri": HUD_URI, "visibility": ["model", "app"]},
    "ui/resourceUri": HUD_URI,
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "Forensic Redline Vault"},
            {"type": "global", "title": "Forensic Redline Vault"},
        ]
    },
}


# ---------------------------------------------------------------------------
# 1. Air-Gap SHA-256 Weight Manifest Builder & Offline Env Verifier
# ---------------------------------------------------------------------------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def build_weight_manifest(weights_dir: str) -> dict[str, Any]:
    """Scan a pre-seeded local Docling / OCR model cache directory and record pinned SHA-256 sums."""
    entries: list[dict[str, Any]] = []
    root_abs = os.path.abspath(weights_dir)
    if os.path.isdir(root_abs):
        for r, dirs, files in os.walk(root_abs):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            for fn in sorted(files):
                if fn.startswith("."):
                    continue
                fp = os.path.join(r, fn)
                if os.path.islink(fp) and not os.path.exists(fp):
                    continue
                entries.append({
                    "rel_path": os.path.relpath(fp, root_abs).replace("\\", "/"),
                    "bytes": os.path.getsize(fp),
                    "sha256": sha256_file(fp),
                })
    manifest_digest = hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return {
        "manifest_version": "1.0",
        "files_count": len(entries),
        "manifest_sha256_16": manifest_digest,
        "required_env": dict(REQUIRED_AIRGAP_ENV),
        "artifacts": entries,
    }


def verify_airgap_readiness(
    weights_dir: str,
    manifest: dict[str, Any],
    env_override: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Verify strict offline HF/Docling env flags and byte-for-byte SHA-256 weight integrity."""
    env = env_override if env_override is not None else dict(os.environ)
    missing_env: list[str] = []
    for k, expected in REQUIRED_AIRGAP_ENV.items():
        if str(env.get(k, "")).strip() != expected:
            missing_env.append(f"{k}={expected} (got '{env.get(k, '')}')")

    mismatches: list[str] = []
    missing_files: list[str] = []
    verified_files = 0
    root_abs = os.path.abspath(weights_dir)

    for item in manifest.get("artifacts") or []:
        rel = item["rel_path"]
        fp = os.path.join(root_abs, rel)
        if not os.path.isfile(fp):
            missing_files.append(rel)
            continue
        actual_sha = sha256_file(fp)
        if actual_sha != item["sha256"]:
            mismatches.append(f"{rel} (expected {item['sha256'][:12]}…, got {actual_sha[:12]}…)")
        else:
            verified_files += 1

    ok = not missing_env and not mismatches and not missing_files
    return {
        "airgap_verified": ok,
        "verified_files": verified_files,
        "missing_env_flags": missing_env,
        "missing_files": missing_files,
        "sha256_mismatches": mismatches,
        "recommended_exports": "export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1",
    }


# ---------------------------------------------------------------------------
# 2. Deterministic Clause & Table Contract Redline Differ
# ---------------------------------------------------------------------------

def _parse_clauses_and_tables(doc_text: str) -> tuple[dict[str, str], list[str], list[list[list[str]]]]:
    clauses: dict[str, str] = {}
    clause_order: list[str] = []
    tables: list[list[list[str]]] = []
    cur_id = "PREAMBLE"
    cur_buf: list[str] = []
    cur_table: list[list[str]] = []

    for raw_line in (doc_text or "").splitlines():
        line = raw_line.strip()
        if line.startswith("|") and line.endswith("|") and line.count("|") >= 2:
            cells = [c.strip() for c in line.strip("|").split("|")]
            if not all(re.fullmatch(r"[-: ]*", c) for c in cells):
                cur_table.append(cells)
            continue
        else:
            if cur_table:
                tables.append(cur_table)
                cur_table = []

        if not line:
            continue

        m = CLAUSE_HEADING_RE.match(line)
        if m:
            if cur_buf:
                clauses[cur_id] = " ".join(cur_buf).strip()
                if cur_id not in clause_order:
                    clause_order.append(cur_id)
            cur_id = m.group(1)
            rest = m.group(2).strip()
            cur_buf = [rest] if rest else []
        else:
            cur_buf.append(line)

    if cur_table:
        tables.append(cur_table)
    if cur_buf:
        clauses[cur_id] = " ".join(cur_buf).strip()
        if cur_id not in clause_order:
            clause_order.append(cur_id)

    return clauses, clause_order, tables


def _classify_clause_mutation(before: str, after: str) -> tuple[str, list[str]]:
    reasons: list[str] = []
    severity = "LOW"

    nums_a = CURRENCY_NUM_RE.findall(before)
    nums_b = CURRENCY_NUM_RE.findall(after)
    if nums_a != nums_b:
        severity = "CRITICAL"
        reasons.append(f"Numeric/commercial term changed ({', '.join(nums_a) or 'none'} -> {', '.join(nums_b) or 'none'})")

    low_a, low_b = before.lower(), after.lower()
    for src_modal, dst_modal in MODAL_FLIP_PAIRS:
        if src_modal in low_a and src_modal not in low_b and dst_modal in low_b:
            severity = "CRITICAL"
            reasons.append(f"Obligation/polarity flip (`{src_modal}` -> `{dst_modal}`)")

    if HIGH_RISK_LEGAL_TERMS.search(before) or HIGH_RISK_LEGAL_TERMS.search(after):
        if severity != "CRITICAL":
            severity = "HIGH"
        reasons.append("Regulated liability/indemnity/termination/governing-law clause modified")

    if not reasons:
        reasons.append("Textual wording edit")
    return severity, reasons


def diff_contracts(baseline_text: str, counterparty_text: str) -> dict[str, Any]:
    """Deterministically diff numbered clauses and Markdown fee/schedule tables between two drafts."""
    c_base, order_base, t_base = _parse_clauses_and_tables(baseline_text)
    c_cand, order_cand, t_cand = _parse_clauses_and_tables(counterparty_text)

    all_ids: list[str] = []
    for cid in order_base + order_cand:
        if cid not in all_ids:
            all_ids.append(cid)

    clause_diffs: list[dict[str, Any]] = []
    for cid in all_ids:
        a = c_base.get(cid)
        b = c_cand.get(cid)
        if a == b:
            continue
        if a is None:
            sev = "CRITICAL" if (HIGH_RISK_LEGAL_TERMS.search(b or "") or CURRENCY_NUM_RE.search(b or "")) else "HIGH"
            clause_diffs.append({
                "clause_id": cid,
                "change_type": "ADDED",
                "severity": sev,
                "reasons": ["New counterparty clause inserted"],
                "baseline": "",
                "counterparty": b or "",
            })
        elif b is None:
            sev = "CRITICAL" if HIGH_RISK_LEGAL_TERMS.search(a) else "HIGH"
            clause_diffs.append({
                "clause_id": cid,
                "change_type": "DELETED",
                "severity": sev,
                "reasons": ["Baseline protective clause deleted"],
                "baseline": a,
                "counterparty": "",
            })
        else:
            sev, reasons = _classify_clause_mutation(a, b)
            inline = " ".join(
                difflib.ndiff(a.split(), b.split())
            )
            clause_diffs.append({
                "clause_id": cid,
                "change_type": "MODIFIED",
                "severity": sev,
                "reasons": reasons,
                "baseline": a,
                "counterparty": b,
                "word_diff": inline[:700],
            })

    table_diffs: list[dict[str, Any]] = []
    max_t = max(len(t_base), len(t_cand))
    for tidx in range(max_t):
        tb = t_base[tidx] if tidx < len(t_base) else []
        tc = t_cand[tidx] if tidx < len(t_cand) else []
        max_r = max(len(tb), len(tc))
        for ridx in range(max_r):
            rb = tb[ridx] if ridx < len(tb) else []
            rc = tc[ridx] if ridx < len(tc) else []
            if rb != rc:
                row_label = (rb[0] if rb else (rc[0] if rc else f"row-{ridx}"))
                table_diffs.append({
                    "table_index": tidx + 1,
                    "row_index": ridx + 1,
                    "row_key": row_label,
                    "severity": "CRITICAL" if (CURRENCY_NUM_RE.search(" ".join(rb + rc))) else "HIGH",
                    "baseline_cells": rb,
                    "counterparty_cells": rc,
                })

    crit_count = sum(1 for d in clause_diffs if d["severity"] == "CRITICAL") + sum(1 for t in table_diffs if t["severity"] == "CRITICAL")
    high_count = sum(1 for d in clause_diffs if d["severity"] == "HIGH") + sum(1 for t in table_diffs if t["severity"] == "HIGH")
    verdict = "CLEAN_PARITY" if (not clause_diffs and not table_diffs) else ("CRITICAL_REDLINE_ALERT" if crit_count > 0 else "REVIEW_CHANGES")

    digest_src = json.dumps({"clauses": clause_diffs, "tables": table_diffs}, sort_keys=True).encode("utf-8")
    return {
        "verdict": verdict,
        "critical_count": crit_count,
        "high_count": high_count,
        "clause_changes_count": len(clause_diffs),
        "table_cell_changes_count": len(table_diffs),
        "receipt_sha256_16": hashlib.sha256(digest_src).hexdigest()[:16],
        "clause_diffs": clause_diffs,
        "table_diffs": table_diffs,
    }


# ---------------------------------------------------------------------------
# 3. SEP-1865 Contract Redline HUD
# ---------------------------------------------------------------------------

REDLINE_HUD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Forensic Contract Redline HUD · FreeholdLabs</title>
<style>
  :root {
    --bg: #070a10; --panel: #0d131f; --border: #1e293b;
    --cyan: #38bdf8; --green: #22c55e; --red: #ef4444; --amber: #f59e0b;
    --text: #f8fafc; --muted: #94a3b8; --dim: #64748b;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: 'Geist', -apple-system, sans-serif; padding: 14px; line-height: 1.45; }
  .mono { font-family: 'JetBrains Mono', ui-monospace, monospace; }
  .shell { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .top { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding-bottom: 12px; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .eyebrow { color: var(--cyan); font-size: 10.5px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
  .title { font-size: 16px; font-weight: 800; margin-top: 2px; }
  .pill { padding: 4px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 700; background: rgba(56,189,248,0.14); color: var(--cyan); border: 1px solid rgba(56,189,248,0.4); }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 9px; margin-top: 12px; }
  @media (max-width: 680px) { .grid { grid-template-columns: repeat(2, 1fr); } }
  .card { background: #070b13; border: 1px solid var(--border); border-radius: 9px; padding: 9px 11px; }
  .k { font-size: 10px; color: var(--dim); font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
  .v { font-size: 16px; font-weight: 800; margin-top: 3px; }
  .diff-card { background: #070b13; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-top: 9px; font-size: 12px; }
  .del { color: #fca5a5; text-decoration: line-through; }
  .ins { color: #86efac; }
</style>
</head>
<body>
<div class="shell">
  <div class="top">
    <div>
      <div class="eyebrow">FreeholdLabs · HF_HUB_OFFLINE=1 Air-Gap Document Vault</div>
      <div class="title">Forensic Clause &amp; Table Redline HUD</div>
    </div>
    <span class="pill mono" id="verdictPill">AIR-GAP READY</span>
  </div>
  <div class="grid">
    <div class="card"><div class="k">Critical Alerts</div><div class="v mono" id="mCrit" style="color:var(--red);">0</div></div>
    <div class="card"><div class="k">Clause Mutations</div><div class="v mono" id="mClause" style="color:var(--cyan);">0</div></div>
    <div class="card"><div class="k">Table Row Diffs</div><div class="v mono" id="mTable" style="color:var(--amber);">0</div></div>
    <div class="card"><div class="k">Receipt Digest</div><div class="v mono" id="mSha" style="color:var(--green);">—</div></div>
  </div>
  <div id="diffsMount" style="margin-top:10px;font-size:12px;color:var(--muted);">
    Run <code>redline_contract_clauses</code> to inspect deterministic clause &amp; table mutations.
  </div>
</div>
<script>
(function() {
  let rpcId = 1;
  const pending = new Map();
  function post(msg) { if (window.parent && window.parent !== window) window.parent.postMessage(msg, "*"); }
  function sendRequest(method, params) {
    const id = rpcId++;
    return new Promise((resolve, reject) => {
      pending.set(id, {resolve, reject});
      post({jsonrpc: "2.0", id, method, params: params || {}});
      setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error("timeout")); } }, 4000);
    });
  }
  function notifySize() {
    post({jsonrpc: "2.0", method: "ui/notifications/size-changed", params: {
      width: Math.ceil(document.documentElement.scrollWidth || 640),
      height: Math.ceil(document.documentElement.scrollHeight || 260)
    }});
  }
  function esc(s) { return String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
  function render(sc) {
    const r = sc && (sc.redline || sc);
    if (!r || r.clause_changes_count === undefined) return;
    document.getElementById("mCrit").textContent = String(r.critical_count || 0);
    document.getElementById("mClause").textContent = String(r.clause_changes_count || 0);
    document.getElementById("mTable").textContent = String(r.table_cell_changes_count || 0);
    document.getElementById("mSha").textContent = String(r.receipt_sha256_16 || "—").slice(0, 10);
    document.getElementById("verdictPill").textContent = r.verdict || "VERIFIED";
    const items = (r.clause_diffs || []).map(d =>
      `<div class="diff-card"><div class="mono" style="color:var(--red);font-weight:700;">[${esc(d.severity)}] Clause ${esc(d.clause_id)} (${esc(d.change_type)}) — ${esc((d.reasons||[]).join("; "))}</div>` +
      (d.baseline ? `<div class="del" style="margin-top:4px;">− ${esc(d.baseline)}</div>` : "") +
      (d.counterparty ? `<div class="ins" style="margin-top:4px;">+ ${esc(d.counterparty)}</div>` : "") +
      `</div>`
    );
    (r.table_diffs || []).forEach(t => {
      items.push(`<div class="diff-card"><div class="mono" style="color:var(--amber);font-weight:700;">[${esc(t.severity)}] Table ${t.table_index} Row ${t.row_index} (${esc(t.row_key)})</div>` +
        `<div class="del">− | ${esc((t.baseline_cells||[]).join(" | "))} |</div>` +
        `<div class="ins">+ | ${esc((t.counterparty_cells||[]).join(" | "))} |</div></div>`);
    });
    document.getElementById("diffsMount").innerHTML = items.join("") || `<div class="mono" style="color:var(--green);">✓ Exact clause &amp; table parity verified.</div>`;
    notifySize();
  }
  window.addEventListener("message", (ev) => {
    const msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id !== undefined && (msg.result !== undefined || msg.error !== undefined)) {
      const p = pending.get(msg.id);
      if (p) { pending.delete(msg.id); msg.error ? p.reject(msg.error) : p.resolve(msg.result); }
      return;
    }
    if (msg.method === "ping") { post({jsonrpc: "2.0", id: msg.id, result: {}}); return; }
    if (msg.method === "ui/notifications/tool-result" && msg.params && msg.params.structuredContent) render(msg.params.structuredContent);
  });
  sendRequest("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "Forensic Redline Vault", version: "1.0.0"},
    appCapabilities: {}
  }).then(() => { post({jsonrpc: "2.0", method: "ui/notifications/initialized", params: {}}); notifySize(); }).catch(() => notifySize());
})();
</script>
</body>
</html>
"""


class ForensicDoclingVaultMCPServer:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_redline: dict[str, Any] | None = None

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "redline_contract_clauses",
                "title": "Deterministic Clause & Table-Cell Contract Redline Diff",
                "description": (
                    "Compare baseline vs counterparty agreement drafts across numbered clauses and Markdown schedules/tables, "
                    "flagging silent liability-cap, currency, percentage, notice-period, and modal-verb (`shall not` -> `may`) flips."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "baseline_text": {"type": "string", "description": "Approved baseline agreement text."},
                        "counterparty_text": {"type": "string", "description": "Returned counterparty draft text."},
                    },
                    "required": ["baseline_text", "counterparty_text"],
                },
                "_meta": INLINE_HUD_META,
            },
            {
                "name": "generate_airgap_weight_manifest",
                "title": "Generate Pinned SHA-256 Weight Manifest for Offline Docling / OCR Cache",
                "description": "Compute SHA-256 digests for every pre-seeded model file in a local directory for `HF_HUB_OFFLINE=1` air-gap deployment.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "weights_dir": {"type": "string", "description": "Local pre-seeded model cache directory."},
                    },
                    "required": ["weights_dir"],
                },
            },
            {
                "name": "verify_airgap_docling_cache",
                "title": "Verify `HF_HUB_OFFLINE=1` Environment & Pinned Weight SHA-256 Integrity",
                "description": "Confirm offline environment locks and verify local Docling/OCR model files against a pinned SHA-256 manifest.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "weights_dir": {"type": "string"},
                        "manifest": {"type": "object"},
                    },
                    "required": ["weights_dir", "manifest"],
                },
            },
            {
                "name": "open_redline_vault_hud",
                "title": "Forensic Redline Vault",
                "description": "Open the SEP-1865 Forensic Contract Clause & Table Redline HUD.",
                "inputSchema": {"type": "object", "properties": {}},
                "_meta": PANE_HUD_META,
            },
        ]

    def handle_rpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if msg_id is None and method.startswith("notifications/"):
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                        "extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [HUD_MIME]}},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.list_tools()}}
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"resources": [{"uri": HUD_URI, "name": "Forensic Redline Vault HUD", "mimeType": HUD_MIME}]},
            }
        if method == "resources/read":
            if params.get("uri") != HUD_URI:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Unknown URI"}}
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"contents": [{"uri": HUD_URI, "mimeType": HUD_MIME, "text": REDLINE_HUD_HTML}]},
            }

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}

            if name == "open_redline_vault_hud":
                snap = self.last_redline or {
                    "verdict": "READY",
                    "critical_count": 0,
                    "clause_changes_count": 0,
                    "table_cell_changes_count": 0,
                    "receipt_sha256_16": "airgap-ready",
                    "clause_diffs": [],
                    "table_diffs": [],
                }
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Forensic Redline Vault HUD ready ({snap['verdict']})."}],
                        "structuredContent": {"tool": name, "redline": snap},
                    },
                }

            if name == "redline_contract_clauses":
                res = diff_contracts(str(args.get("baseline_text") or ""), str(args.get("counterparty_text") or ""))
                with self._lock:
                    self.last_redline = res
                lines = [
                    f"Contract Redline [{res['verdict']}] · Critical: {res['critical_count']} · Clauses changed: {res['clause_changes_count']} · Table rows changed: {res['table_cell_changes_count']} · sha256:{res['receipt_sha256_16']}"
                ]
                for d in res["clause_diffs"]:
                    lines.append(f"- [{d['severity']}] Clause {d['clause_id']} ({d['change_type']}): {'; '.join(d['reasons'])}")
                for t in res["table_diffs"]:
                    lines.append(f"- [{t['severity']}] Table {t['table_index']} Row {t['row_index']} ({t['row_key']}): {t['baseline_cells']} -> {t['counterparty_cells']}")
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(lines)}],
                        "structuredContent": {"tool": name, "redline": res},
                    },
                }

            if name == "generate_airgap_weight_manifest":
                man = build_weight_manifest(str(args.get("weights_dir") or "."))
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(man, indent=2)}],
                        "structuredContent": {"tool": name, "manifest": man},
                    },
                }

            if name == "verify_airgap_docling_cache":
                ver = verify_airgap_readiness(str(args.get("weights_dir") or "."), dict(args.get("manifest") or {}))
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(ver, indent=2)}],
                        "structuredContent": {"tool": name, "verification": ver},
                    },
                }

            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_http_handler(mcp_server: ForensicDoclingVaultMCPServer):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                raw = json.dumps({"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path.startswith("/ui"):
                raw = REDLINE_HUD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_error(405, "Use POST /mcp or GET /ui")

        def do_POST(self) -> None:
            if not self.path.startswith("/mcp"):
                self.send_error(404, "Endpoint is /mcp")
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            resp = mcp_server.handle_rpc(body)
            if resp is None:
                self.send_response(202)
                self.end_headers()
                return
            raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="forensic-docling-vault-mcp — Air-gap weight verifier & contract redline MCP.")
    ap.add_argument("--http", type=int, default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--build-manifest", default=None, help="Build SHA-256 weight manifest JSON for local weights directory")
    args = ap.parse_args()

    if args.build_manifest:
        print(json.dumps(build_weight_manifest(args.build_manifest), indent=2))
        return 0

    srv = ForensicDoclingVaultMCPServer()
    if args.http is not None:
        httpd = ThreadedHTTPServer((args.host, args.http), make_http_handler(srv))
        sys.stderr.write(f"{SERVER_NAME} v{SERVER_VERSION} listening on http://{args.host}:{args.http}/mcp\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            continue
        resp = srv.handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
