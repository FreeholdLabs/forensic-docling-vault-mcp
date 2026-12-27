"""Unit tests for forensic-docling-vault-mcp (SHA-256 air-gap weight verifier, clause/table redliner, SEP-1865 HUD)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import docling_vault_mcp


class TestForensicDoclingVaultMCP(unittest.TestCase):
    def test_airgap_weight_manifest_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wfile = os.path.join(td, "layout_v2.safetensors")
            with open(wfile, "wb") as fh:
                fh.write(b"pinned-model-weights-v1")

            manifest = docling_vault_mcp.build_weight_manifest(td)
            self.assertEqual(manifest["files_count"], 1)

            locked_env = {
                "HF_HUB_OFFLINE": "1",
                "TRANSFORMERS_OFFLINE": "1",
                "HF_HUB_DISABLE_TELEMETRY": "1",
                "DO_NOT_TRACK": "1",
            }
            ok = docling_vault_mcp.verify_airgap_readiness(td, manifest, env_override=locked_env)
            self.assertTrue(ok["airgap_verified"])

            # Missing HF_HUB_OFFLINE must fail
            bad_env = docling_vault_mcp.verify_airgap_readiness(td, manifest, env_override={})
            self.assertFalse(bad_env["airgap_verified"])
            self.assertGreater(len(bad_env["missing_env_flags"]), 0)

            # Weight byte tamper must fail SHA-256 verification
            with open(wfile, "wb") as fh:
                fh.write(b"tampered-weights")
            tampered = docling_vault_mcp.verify_airgap_readiness(td, manifest, env_override=locked_env)
            self.assertFalse(tampered["airgap_verified"])
            self.assertEqual(len(tampered["sha256_mismatches"]), 1)

    def test_clause_polarity_cap_and_table_redline_detection(self) -> None:
        base = (
            "1.1 Scope: Local appliance delivery.\n"
            "4.2 Sub-Processors: Supplier shall not transfer data outside the enclave.\n"
            "7.1 Liability Cap: Total liability is capped at £2,000,000.\n\n"
            "| Plan | Fee |\n| --- | --- |\n| Sovereign | £18,000 |\n"
        )
        cand = (
            "1.1 Scope: Local appliance delivery.\n"
            "4.2 Sub-Processors: Supplier may transfer data outside the enclave.\n"
            "7.1 Liability Cap: Total liability is capped at £200,000.\n\n"
            "| Plan | Fee |\n| --- | --- |\n| Sovereign | £29,000 |\n"
        )
        srv = docling_vault_mcp.ForensicDoclingVaultMCPServer()
        res = srv.handle_rpc({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "redline_contract_clauses", "arguments": {"baseline_text": base, "counterparty_text": cand}},
        })
        red = res["result"]["structuredContent"]["redline"]
        self.assertEqual(red["verdict"], "CRITICAL_REDLINE_ALERT")
        self.assertEqual(red["clause_changes_count"], 2)
        self.assertEqual(red["table_cell_changes_count"], 1)
        self.assertGreaterEqual(red["critical_count"], 3)

        pane = srv.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "open_redline_vault_hud", "arguments": {}}})
        self.assertIn("CRITICAL_REDLINE_ALERT", pane["result"]["content"][0]["text"])
        hud = srv.handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "ui://forensic-docling/redline-hud.html"}})
        self.assertEqual(hud["result"]["contents"][0]["mimeType"], "text/html;profile=mcp-app")

    def test_space_short_description_limit(self) -> None:
        rm = os.path.join(os.path.dirname(__file__), "..", "huggingface-space", "README.md")
        with open(rm, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("short_description:"):
                    self.assertLessEqual(len(line.split(":", 1)[1].strip()), 60)


if __name__ == "__main__":
    unittest.main()
