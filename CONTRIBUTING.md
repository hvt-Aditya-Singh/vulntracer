# Contributing

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip
pytest -m "not live"                   # fast, no internet
pytest -m live                         # uses the real osv-scanner
ruff check . && ruff format --check . && mypy
```

Write a failing test first, then the change.

## Rules that must not break

- Facts come only from databases. An AI answer can add an explanation, never a fact.
- Nothing from the scanned project is run, and its settings cannot hide findings.
- Nothing is dropped silently. If something is not checked or not shown, say so.
- Text from advisories and projects is untrusted. Escape it in every output format.

## Where things are

| File | What it does |
| --- | --- |
| `pipeline.py` | One scan, from a folder to a report. Start here. |
| `engine.py` | Downloads, verifies and runs osv-scanner |
| `findings.py`, `coverage.py` | Reads the results, and finds gaps |
| `manifests.py`, `graph.py` | Direct packages, and what brings in the others |
| `actions.py`, `targets.py` | Groups findings into updates, and checks the proposed versions |
| `parents.py`, `ranges.py` | Finds which version of a parent package to update to |
| `registry.py`, `eol.py`, `lookup.py` | Newer versions and end-of-life dates |
| `evidence.py` | Checks what an AI cites |
| `mcp_server.py` | The server for AI tools |
| `reports/` | Terminal, Markdown, HTML and JSON |
| `plugins/vulntracer/` | One plugin folder for all the AI tools |

To update osv-scanner, change the version and every checksum in `engine.py`, then run the live tests.
