# Log Analyzer

A CLI tool that parses web server log files — including messy real-world ones — and produces an on-call-friendly report.

Handles mixed timestamp formats, varied response-time units, missing status codes, JSON-format lines, and malformed entries without crashing.

---

## Quick Start (fresh machine)

### 1. Prerequisites

Python 3.8 or later. No other requirement is mandatory.

```bash
python --version   # confirm 3.8+
```

Install the optional `rich` library for colored tables. The tool works without it, falling back to plain text.

```bash
pip install rich
```

### 2. Generate a test log file

```bash
python scripts/generate_logs.py
# → writes sample.log (5 000 lines by default)
```

Options:

```bash
python scripts/generate_logs.py --lines 100000 --out big.log
python scripts/generate_logs.py --lines 200 --seed 7   # reproducible
```

### 3. Run the analyzer

```bash
python log_analyzer.py sample.log
```

Options:

```bash
python log_analyzer.py sample.log --top 20        # show top 20 per section (default: 10)
python log_analyzer.py sample.log --no-color      # plain text, no Rich dependency needed
```

---

## What the report shows

| Section | What it tells you |
|---|---|
| **Parse summary** | Total lines, parsed OK, skipped/malformed, JSON-format count |
| **Response time stats** | min / mean / p50 / p95 / p99 / max across all parsed entries |
| **Status code distribution** | Bar chart; 5xx and 4xx highlighted in red/yellow |
| **Top N slowest endpoints** | By average response time; color-coded by threshold |
| **Top N error-prone endpoints** | 4xx+5xx rate; requires ≥ 5 requests to filter noise |
| **Top N IPs** | By request volume (useful for spotting crawlers or misbehaving clients) |
| **Method distribution** | GET/POST/PUT/DELETE breakdown |
| **Skipped line reasons** | Counts per failure category so you know what was dropped and why |

---

## Supported log formats

| Timestamp format | Example |
|---|---|
| ISO 8601 | `2024-03-15T14:23:01Z` |
| Slash date | `2024/03/15 14:23:01` |
| Human-readable | `15-Mar-2024 14:23:01` |
| Unix epoch | `1710512581` |

| Response time | Parsed as |
|---|---|
| `142ms` | 142 ms |
| `0.142s` | 142 ms |
| `142` (bare) | 142 ms (assumed) |

Other handled cases:

- Status code `-` or missing → counted separately, not crashed on
- Extra trailing fields (user-agent strings, referrers with spaces) → silently ignored
- JSON-format lines → parsed field-by-field, included in stats
- Blank lines, stack traces, partial writes → skipped and counted by reason
- Non-UTF-8 bytes in the file → replaced with `U+FFFD`, never crash

---

## Project layout

```
log-analyzer/
├── log_analyzer.py        # main tool (single file, no build step)
├── scripts/
│   └── generate_logs.py   # synthetic log generator for testing
├── README.md
└── ANSWERS.md
```

---

## Running against a file you provide

The tool accepts any path:

```bash
python log_analyzer.py /var/log/myapp/access.log
python log_analyzer.py /tmp/prod-export-2024-03-15.log --top 25
```

It never assumes a specific filename, number of lines, or line format.
