# `forensic-docling-vault-mcp`

**Zero-dependency air-gapped document cache verifier (`HF_HUB_OFFLINE=1` pinned SHA-256 pre-seeder) and deterministic clause- & table-cell contract redline MCP server.**

Legal, clinical, and commercial teams running local document pipelines hit two recurring operational failures:
1. **Silent Runtime Model Downloads:** Document layout & OCR libraries attempt background Hugging Face downloads on first run when weights aren't pre-seeded and verified under `HF_HUB_OFFLINE=1`.
2. **Probabilistic LLM Contract Summaries Missing Silent Flips:** Asking an LLM to "summarise changes" between two 40-page drafts routinely misses a quiet `£2,000,000` → `£200,000` liability cap reduction in a schedule table or a `"shall not"` → `"may"` sub-processor flip in Clause 8.3.

`forensic-docling-vault-mcp` (`docling_vault_mcp.py`, pure Python 3.9+ stdlib, zero `pip` packages) pairs deterministic SHA-256 weight cache verification with exact clause-by-clause and table-cell redline forensics.

- **Interactive Browser Lab (`< 300 ms` Static Space):** [huggingface.co/spaces/FreeholdLabs/contract-redline-vault](https://huggingface.co/spaces/FreeholdLabs/contract-redline-vault)
- **Architecture & Private Enclave Advisory:** [freeholdlabs.org](https://freeholdlabs.org) · [freeholdlabs.org/advisory](https://freeholdlabs.org/advisory)

---

## Quick Start

### Antigravity / MCP Configuration (`stdio` or Streamable HTTP `"serverUrl"`)
```json
{
  "mcpServers": {
    "forensic-docling-vault": {
      "command": "python3",
      "args": ["/path/to/forensic-docling-vault-mcp/docling_vault_mcp.py"]
    }
  }
}
```
For Streamable HTTP (`python3 docling_vault_mcp.py --http 8797`), set `"serverUrl": "http://127.0.0.1:8797/mcp"`.

### Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## Licence & Provenance

MIT Licence · Copyright (c) 2026 FreeholdLabs · [freeholdlabs.org/advisory](https://freeholdlabs.org/advisory) · `advisory@freeholdlabs.org`.
