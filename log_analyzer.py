#!/usr/bin/env python3
"""
log_analyzer.py — Web server log analysis tool.

Parses logs with mixed formats and produces an on-call-friendly report.
Handles ISO/slash/human/epoch timestamps, ms/s/bare response times,
missing status codes, JSON-format lines, and malformed entries gracefully.

Usage:
    python log_analyzer.py path/to/logfile.log
    python log_analyzer.py path/to/logfile.log --top 20 --no-color
"""

import re
import sys
import json
import argparse
from datetime import datetime, timezone
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, List, Tuple, Dict

# ---------------------------------------------------------------------------
# Optional Rich import — degrades gracefully to plain text
# ---------------------------------------------------------------------------
try:
    from rich.console import Console
    from rich.table import Table
    from rich import box as rich_box
    RICH = True
except ImportError:
    RICH = False

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Primary pattern: handles single-token timestamps (ISO 8601, Unix epoch)
# e.g. "2024-03-15T14:23:01Z" or "1710512581"
MAIN_PATTERN = re.compile(
    r"""^
    (?P<timestamp>\S+)                              # single-token timestamp
    \s+
    (?P<ip>\d{1,3}(?:\.\d{1,3}){3})               # IPv4
    \s+
    (?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)
    \s+
    (?P<path>\S+)
    \s+
    (?P<status>\d{3}|-)
    \s+
    (?P<response>[\d.]+(?:ms|s)?)                  # 142ms | 0.142s | 142
    """,
    re.VERBOSE,
)

# Secondary pattern: handles two-token timestamps that contain a space
# e.g. "2024/03/15 14:23:01" or "15-Mar-2024 14:23:01"
# This must be tried AFTER MAIN_PATTERN fails, because MAIN_PATTERN only
# captures the date part and correctly falls through when the next token
# doesn't look like an IP address.
SPACED_TS_PATTERN = re.compile(
    r"""^
    (?P<timestamp>\S+\s+\S+)                       # two-token timestamp
    \s+
    (?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    \s+
    (?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)
    \s+
    (?P<path>\S+)
    \s+
    (?P<status>\d{3}|-)
    \s+
    (?P<response>[\d.]+(?:ms|s)?)
    """,
    re.VERBOSE,
)

# Patterns for lines where the status code is entirely absent.
# Response time MUST carry an explicit unit (ms or s) to avoid mistaking a
# 3-digit bare integer for a status code.
MAIN_NO_STATUS_PATTERN = re.compile(
    r"""^
    (?P<timestamp>\S+)
    \s+
    (?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    \s+
    (?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)
    \s+
    (?P<path>\S+)
    \s+
    (?P<response>[\d.]+(?:ms|s))                   # explicit unit required
    \s*$
    """,
    re.VERBOSE,
)

SPACED_NO_STATUS_PATTERN = re.compile(
    r"""^
    (?P<timestamp>\S+\s+\S+)
    \s+
    (?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    \s+
    (?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)
    \s+
    (?P<path>\S+)
    \s+
    (?P<response>[\d.]+(?:ms|s))
    \s*$
    """,
    re.VERBOSE,
)

# Apache Combined Log Format:
# 192.168.1.1 - - [15/Mar/2024:14:23:01 +0000] "GET /path HTTP/1.1" 200 1234
APACHE_CLF_PATTERN = re.compile(
    r"""^
    (?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    \s+ - \s+ - \s+
    \[(?P<timestamp>[^\]]+)\]
    \s+
    "(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)
    \s+
    (?P<path>\S+)
    [^"]*"
    \s+
    (?P<status>\d{3}|-)
    \s+
    \d+                                            # response bytes (not time)
    """,
    re.VERBOSE,
)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class LogEntry:
    timestamp: Optional[datetime]
    ip: str
    method: str
    path: str
    status: Optional[int]
    response_ms: Optional[float]
    raw_line: str
    line_number: int


@dataclass
class ParseStats:
    total_lines: int = 0
    parsed: int = 0
    skipped: int = 0
    json_lines: int = 0
    skipped_details: List[Tuple[int, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Timestamp parsing
# ---------------------------------------------------------------------------

def parse_timestamp(raw: str) -> Optional[datetime]:
    """
    Try every known timestamp format. Returns None if nothing matches.

    Formats attempted (in order):
      - Unix epoch (all digits)
      - ISO 8601 with/without Z
      - Slash-separated date with time
      - Human-readable (15-Mar-2024 ...)
      - Plain date-time
    """
    raw = raw.strip()

    # Unix epoch: 9–11 digits (covers 2001–2286)
    if re.fullmatch(r'\d{9,11}', raw):
        try:
            return datetime.fromtimestamp(int(raw), tz=timezone.utc)
        except (ValueError, OSError):
            pass

    formats = [
        "%Y-%m-%dT%H:%M:%SZ",    # 2024-03-15T14:23:01Z
        "%Y-%m-%dT%H:%M:%S",     # 2024-03-15T14:23:01
        "%Y/%m/%d %H:%M:%S",     # 2024/03/15 14:23:01
        "%d-%b-%Y %H:%M:%S",     # 15-Mar-2024 14:23:01
        "%Y-%m-%d %H:%M:%S",     # 2024-03-15 14:23:01
        "%d/%b/%Y:%H:%M:%S %z",  # 15/Mar/2024:14:23:01 +0000  (Apache CLF)
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue

    return None


# ---------------------------------------------------------------------------
# Response time parsing
# ---------------------------------------------------------------------------

def parse_response_ms(raw: str) -> Optional[float]:
    """
    Normalize response time to milliseconds regardless of unit suffix.

    Handles:
      142ms  → 142.0
      0.142s → 142.0
      142    → 142.0  (bare number assumed to be ms)
    """
    raw = raw.strip()
    try:
        if raw.endswith("ms"):
            return float(raw[:-2])
        if raw.endswith("s"):
            return float(raw[:-1]) * 1000.0
        return float(raw)          # bare number → assume ms
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Single-line parser
# ---------------------------------------------------------------------------

def parse_line(raw: str, line_number: int) -> Tuple[Optional[LogEntry], Optional[str]]:
    """
    Parse one log line. Returns (LogEntry, None) on success or (None, reason) on failure.

    Reason strings: "blank", "json", "malformed"
    JSON lines are parsed and returned as valid entries; "json" is informational only.
    """
    line = raw.strip()

    if not line:
        return None, "blank"

    # --- JSON-format lines ---
    if line.startswith("{"):
        try:
            obj = json.loads(line)
            ts_raw   = obj.get("timestamp") or obj.get("time") or obj.get("ts")
            ip       = str(obj.get("ip") or obj.get("remote_addr") or obj.get("host") or "0.0.0.0")
            method   = str(obj.get("method") or "GET").upper()
            path     = str(obj.get("path") or obj.get("url") or obj.get("uri") or "/")
            status_r = obj.get("status") or obj.get("status_code")
            resp_r   = obj.get("response_time") or obj.get("duration") or obj.get("latency")

            ts       = parse_timestamp(str(ts_raw)) if ts_raw is not None else None
            status   = int(status_r) if status_r is not None and str(status_r) != "-" else None
            resp_ms  = parse_response_ms(str(resp_r)) if resp_r is not None else None

            return LogEntry(
                timestamp=ts, ip=ip, method=method, path=path,
                status=status, response_ms=resp_ms,
                raw_line=raw, line_number=line_number,
            ), "json"

        except (json.JSONDecodeError, ValueError):
            return None, "malformed_json"

    # --- Standard format: single-token timestamp (ISO, epoch) ---
    m = MAIN_PATTERN.match(line)
    if m:
        status_str = m.group("status")
        return LogEntry(
            timestamp=parse_timestamp(m.group("timestamp")),
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(status_str) if status_str != "-" else None,
            response_ms=parse_response_ms(m.group("response")),
            raw_line=raw,
            line_number=line_number,
        ), None

    # --- Standard format: space-separated timestamp (slash, human-readable) ---
    # MAIN_PATTERN fails for these because it only captures the date half as the
    # timestamp token; this second pattern grabs both date and time as one group.
    m = SPACED_TS_PATTERN.match(line)
    if m:
        status_str = m.group("status")
        return LogEntry(
            timestamp=parse_timestamp(m.group("timestamp")),
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(status_str) if status_str != "-" else None,
            response_ms=parse_response_ms(m.group("response")),
            raw_line=raw,
            line_number=line_number,
        ), None

    # --- Missing status code — single-token timestamp ---
    # Response time must have an explicit unit (ms/s) to avoid confusing a
    # 3-digit bare integer for a status code.
    m = MAIN_NO_STATUS_PATTERN.match(line)
    if m:
        return LogEntry(
            timestamp=parse_timestamp(m.group("timestamp")),
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=None,
            response_ms=parse_response_ms(m.group("response")),
            raw_line=raw,
            line_number=line_number,
        ), None

    # --- Missing status code — space-separated timestamp ---
    m = SPACED_NO_STATUS_PATTERN.match(line)
    if m:
        return LogEntry(
            timestamp=parse_timestamp(m.group("timestamp")),
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=None,
            response_ms=parse_response_ms(m.group("response")),
            raw_line=raw,
            line_number=line_number,
        ), None

    # --- Apache Combined Log Format ---
    # ip - - [timestamp] "METHOD path proto" status bytes
    # No response time is present; status is parsed, response_ms stays None.
    m = APACHE_CLF_PATTERN.match(line)
    if m:
        status_str = m.group("status")
        return LogEntry(
            timestamp=parse_timestamp(m.group("timestamp")),
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(status_str) if status_str != "-" else None,
            response_ms=None,
            raw_line=raw,
            line_number=line_number,
        ), None

    return None, "malformed"


# ---------------------------------------------------------------------------
# File parser
# ---------------------------------------------------------------------------

def parse_file(path: str) -> Tuple[List[LogEntry], ParseStats]:
    """
    Read a log file line by line. Non-UTF-8 bytes are replaced (not crashed on).
    Returns all successfully parsed entries plus running stats.
    """
    stats = ParseStats()
    entries: List[LogEntry] = []

    try:
        # errors="replace": non-UTF-8 bytes become U+FFFD instead of raising
        with open(path, "r", errors="replace") as f:
            for line_number, raw in enumerate(f, start=1):
                stats.total_lines += 1
                raw = raw.rstrip("\n")

                entry, reason = parse_line(raw, line_number)

                if reason == "json":
                    stats.json_lines += 1
                    stats.parsed += 1
                    entries.append(entry)
                elif entry is not None:
                    stats.parsed += 1
                    entries.append(entry)
                elif reason and reason != "blank":
                    stats.skipped += 1
                    stats.skipped_details.append((line_number, reason))

    except FileNotFoundError:
        print(f"ERROR: File not found: {path}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"ERROR: Permission denied: {path}", file=sys.stderr)
        sys.exit(1)

    return entries, stats


# ---------------------------------------------------------------------------
# Analytics
# ---------------------------------------------------------------------------

def analyze(entries: List[LogEntry], top_n: int = 10) -> Dict:
    if not entries:
        return {}

    # --- Status code distribution ---
    status_counts: Dict[int, int] = defaultdict(int)
    missing_status = 0
    for e in entries:
        if e.status is not None:
            status_counts[e.status] += 1
        else:
            missing_status += 1

    # --- Per-endpoint stats ---
    endpoint_times:  Dict[str, List[float]] = defaultdict(list)
    endpoint_errors: Dict[str, int]         = defaultdict(int)
    endpoint_counts: Dict[str, int]         = defaultdict(int)

    for e in entries:
        key = f"{e.method} {e.path}"
        endpoint_counts[key] += 1
        if e.response_ms is not None:
            endpoint_times[key].append(e.response_ms)
        if e.status is not None and e.status >= 400:
            endpoint_errors[key] += 1

    # Top N slowest by mean response time
    endpoint_avg = {
        k: sum(v) / len(v)
        for k, v in endpoint_times.items() if v
    }
    slowest = sorted(endpoint_avg.items(), key=lambda x: -x[1])[:top_n]

    # Top N highest error rate (minimum 5 requests to avoid noise)
    error_rate = {
        k: endpoint_errors[k] / endpoint_counts[k]
        for k in endpoint_counts
        if endpoint_counts[k] >= 5
    }
    worst_error_rate = sorted(error_rate.items(), key=lambda x: -x[1])[:top_n]

    # --- Top IPs ---
    ip_counts: Dict[str, int] = defaultdict(int)
    for e in entries:
        ip_counts[e.ip] += 1
    top_ips = sorted(ip_counts.items(), key=lambda x: -x[1])[:top_n]

    # --- Method distribution ---
    method_counts: Dict[str, int] = defaultdict(int)
    for e in entries:
        method_counts[e.method] += 1

    # --- Hourly bucketing ---
    hourly: Dict[str, int] = defaultdict(int)
    for e in entries:
        if e.timestamp:
            bucket = e.timestamp.strftime("%Y-%m-%d %H:00")
            hourly[bucket] += 1

    # --- Response time percentiles ---
    all_times = sorted(e.response_ms for e in entries if e.response_ms is not None)
    rt_stats: Dict[str, float] = {}
    if all_times:
        n = len(all_times)
        rt_stats = {
            "min":  all_times[0],
            "max":  all_times[-1],
            "mean": sum(all_times) / n,
            "p50":  all_times[int(n * 0.50)],
            "p95":  all_times[min(int(n * 0.95), n - 1)],
            "p99":  all_times[min(int(n * 0.99), n - 1)],
        }

    return {
        "status_counts":   dict(sorted(status_counts.items())),
        "missing_status":  missing_status,
        "slowest":         slowest,
        "worst_error_rate": worst_error_rate,
        "top_ips":         top_ips,
        "method_counts":   dict(method_counts),
        "hourly":          sorted(hourly.items()),
        "rt_stats":        rt_stats,
        "endpoint_counts": endpoint_counts,
        "endpoint_errors": endpoint_errors,
    }


# ---------------------------------------------------------------------------
# Plain-text reporter (no dependencies)
# ---------------------------------------------------------------------------

def report_plain(entries: List[LogEntry], stats: ParseStats, analysis: Dict, top_n: int) -> None:
    total   = stats.total_lines
    parsed  = stats.parsed
    skipped = stats.skipped

    print("=" * 62)
    print("  LOG ANALYZER REPORT")
    print("=" * 62)
    print(f"  Total lines      : {total:,}")
    print(f"  Parsed OK        : {parsed:,} ({parsed/total*100:.1f}%)")
    print(f"  Skipped/malformed: {skipped:,} ({skipped/total*100:.1f}%)")
    print(f"  JSON-format lines: {stats.json_lines:,}")

    rt = analysis.get("rt_stats", {})
    if rt:
        print()
        print("RESPONSE TIME (ms)")
        print(f"  min={rt['min']:.0f}  mean={rt['mean']:.0f}  "
              f"p50={rt['p50']:.0f}  p95={rt['p95']:.0f}  p99={rt['p99']:.0f}  max={rt['max']:.0f}")

    print()
    print("STATUS CODE DISTRIBUTION")
    max_c = max(analysis["status_counts"].values(), default=1)
    for code, count in analysis["status_counts"].items():
        bar = "█" * max(1, int(count / max_c * 30))
        print(f"  {code}  {count:>8,}  {bar}")
    if analysis.get("missing_status"):
        print(f"  ---  {analysis['missing_status']:>8,}  (missing/unknown)")

    print()
    print(f"TOP {top_n} SLOWEST ENDPOINTS (avg ms)")
    for i, (ep, avg) in enumerate(analysis.get("slowest", []), 1):
        cnt = analysis["endpoint_counts"].get(ep, 0)
        print(f"  {i:>2}. {avg:>8.1f}ms  {ep}  ({cnt:,} reqs)")

    print()
    print(f"TOP {top_n} ERROR-PRONE ENDPOINTS (4xx/5xx rate, min 5 reqs)")
    for ep, rate in analysis.get("worst_error_rate", []):
        cnt = analysis["endpoint_counts"].get(ep, 0)
        errs = analysis["endpoint_errors"].get(ep, 0)
        print(f"  {rate*100:>5.1f}%  {ep}  ({errs}/{cnt} reqs)")

    print()
    print(f"TOP {top_n} IPs BY REQUESTS")
    for ip, count in analysis.get("top_ips", []):
        print(f"  {count:>8,}  {ip}")

    print()
    print("HTTP METHOD DISTRIBUTION")
    for method, count in sorted(analysis.get("method_counts", {}).items()):
        print(f"  {method:<8} {count:,}")

    hourly = analysis.get("hourly", [])
    if hourly:
        print()
        print("TRAFFIC BY HOUR")
        max_h = max(c for _, c in hourly) or 1
        for bucket, count in hourly:
            bar = "█" * max(1, int(count / max_h * 28))
            print(f"  {bucket}  {bar:<28}  {count:,}")

    if skipped:
        print()
        print(f"SKIPPED LINE REASONS  ({skipped:,} total)")
        reason_counts: Dict[str, int] = defaultdict(int)
        for _, reason in stats.skipped_details:
            reason_counts[reason] += 1
        for reason, cnt in sorted(reason_counts.items(), key=lambda x: -x[1]):
            print(f"  {cnt:>6,}  {reason}")

    print("=" * 62)


# ---------------------------------------------------------------------------
# Rich reporter (color, tables, bars)
# ---------------------------------------------------------------------------

def report_rich(entries: List[LogEntry], stats: ParseStats, analysis: Dict, top_n: int) -> None:
    console = Console()
    total   = stats.total_lines
    parsed  = stats.parsed
    skipped = stats.skipped

    console.rule("[bold cyan]LOG ANALYZER REPORT[/]")
    console.print()

    # Summary
    t = Table(show_header=False, box=rich_box.SIMPLE, padding=(0, 1))
    t.add_column("k", style="dim")
    t.add_column("v", style="bold")
    t.add_row("Total lines",       f"{total:,}")
    t.add_row("Parsed OK",         f"[green]{parsed:,}[/] ({parsed/total*100:.1f}%)")
    t.add_row("Skipped/malformed", (f"[red]{skipped:,}[/]" if skipped else f"{skipped:,}") +
                                    f" ({skipped/total*100:.1f}%)")
    t.add_row("JSON-format lines", f"{stats.json_lines:,}")
    console.print(t)

    # Response time
    rt = analysis.get("rt_stats", {})
    if rt:
        console.rule("[yellow]Response Time (ms)[/]")
        rt_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
        for col in ["min", "mean", "p50", "p95", "p99", "max"]:
            rt_t.add_column(col, justify="right")
        rt_t.add_row(*[f"{rt[k]:.0f}" for k in ("min", "mean", "p50", "p95", "p99", "max")])
        console.print(rt_t)
        console.print()

    # Status codes
    console.rule("[yellow]Status Code Distribution[/]")
    sc_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
    sc_t.add_column("Code", justify="right")
    sc_t.add_column("Count", justify="right")
    sc_t.add_column("Bar")
    max_c = max(analysis["status_counts"].values(), default=1)
    for code, count in analysis["status_counts"].items():
        bar_len = max(1, int(count / max_c * 30))
        color = "green" if code < 300 else ("yellow" if code < 400 else
                ("orange1" if code < 500 else "red"))
        sc_t.add_row(str(code), f"{count:,}", f"[{color}]{'█' * bar_len}[/]")
    if analysis.get("missing_status"):
        sc_t.add_row("[dim]---[/]", f"{analysis['missing_status']:,}", "[dim](missing)[/]")
    console.print(sc_t)
    console.print()

    # Slowest endpoints
    console.rule(f"[yellow]Top {top_n} Slowest Endpoints (avg ms)[/]")
    sl_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
    sl_t.add_column("#",        justify="right")
    sl_t.add_column("Avg ms",   justify="right")
    sl_t.add_column("Endpoint")
    sl_t.add_column("Requests", justify="right")
    for i, (ep, avg) in enumerate(analysis.get("slowest", []), 1):
        cnt = analysis["endpoint_counts"].get(ep, 0)
        color = "red" if avg > 1000 else ("yellow" if avg > 300 else "green")
        sl_t.add_row(str(i), f"[{color}]{avg:.0f}[/]", ep, f"{cnt:,}")
    console.print(sl_t)
    console.print()

    # Error-prone endpoints
    console.rule(f"[yellow]Top {top_n} Error-Prone Endpoints (min 5 reqs)[/]")
    er_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
    er_t.add_column("Error Rate", justify="right")
    er_t.add_column("Endpoint")
    er_t.add_column("Errors", justify="right")
    er_t.add_column("Requests", justify="right")
    for ep, rate in analysis.get("worst_error_rate", []):
        cnt  = analysis["endpoint_counts"].get(ep, 0)
        errs = analysis["endpoint_errors"].get(ep, 0)
        color = "red" if rate > 0.5 else ("yellow" if rate > 0.1 else "white")
        er_t.add_row(f"[{color}]{rate*100:.1f}%[/]", ep, f"{errs:,}", f"{cnt:,}")
    console.print(er_t)
    console.print()

    # Top IPs
    console.rule(f"[yellow]Top {top_n} IPs by Requests[/]")
    ip_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
    ip_t.add_column("Requests", justify="right")
    ip_t.add_column("IP Address")
    for ip, count in analysis.get("top_ips", []):
        ip_t.add_row(f"{count:,}", ip)
    console.print(ip_t)
    console.print()

    # Method distribution
    console.rule("[yellow]HTTP Method Distribution[/]")
    m_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
    m_t.add_column("Method")
    m_t.add_column("Count", justify="right")
    for method, count in sorted(analysis.get("method_counts", {}).items()):
        m_t.add_row(method, f"{count:,}")
    console.print(m_t)
    console.print()

    # Hourly traffic
    hourly = analysis.get("hourly", [])
    if hourly:
        console.rule("[yellow]Traffic by Hour[/]")
        h_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
        h_t.add_column("Hour")
        h_t.add_column("Requests", justify="right")
        h_t.add_column("Bar")
        max_h = max(c for _, c in hourly) or 1
        for bucket, count in hourly:
            bar_len = max(1, int(count / max_h * 28))
            h_t.add_row(bucket, f"{count:,}", f"[cyan]{'█' * bar_len}[/]")
        console.print(h_t)
        console.print()

    # Skipped breakdown
    if skipped:
        console.print()
        console.rule("[red]Skipped Lines[/]")
        reason_counts: Dict[str, int] = defaultdict(int)
        for _, reason in stats.skipped_details:
            reason_counts[reason] += 1
        sk_t = Table(show_header=True, box=rich_box.SIMPLE_HEAVY)
        sk_t.add_column("Count", justify="right")
        sk_t.add_column("Reason")
        for reason, cnt in sorted(reason_counts.items(), key=lambda x: -x[1]):
            sk_t.add_row(f"[red]{cnt:,}[/]", reason)
        console.print(sk_t)

    console.print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    # Force UTF-8 stdout so block-drawing characters render correctly on
    # Windows terminals that default to a legacy code page (cp1252 etc.).
    # AttributeError guard covers edge cases where stdout is not a TextIOWrapper.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

    parser = argparse.ArgumentParser(
        description="Analyze web server log files with mixed formats.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument(
        "--top", type=int, default=10,
        help="Number of top results per section (default: 10)",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable Rich output; use plain text instead",
    )
    args = parser.parse_args()

    print(f"Parsing {args.logfile!r} ...", file=sys.stderr)
    entries, stats = parse_file(args.logfile)
    print(
        f"Done — {stats.total_lines:,} lines: "
        f"{stats.parsed:,} parsed, {stats.skipped:,} skipped.",
        file=sys.stderr,
    )

    if not entries:
        print("No valid log entries found. Exiting.", file=sys.stderr)
        sys.exit(1)

    analysis = analyze(entries, top_n=args.top)

    if RICH and not args.no_color:
        report_rich(entries, stats, analysis, args.top)
    else:
        report_plain(entries, stats, analysis, args.top)


if __name__ == "__main__":
    main()
