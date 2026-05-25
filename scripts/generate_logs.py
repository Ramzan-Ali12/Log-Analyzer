#!/usr/bin/env python3
"""
scripts/generate_logs.py — Generate a synthetic web-server log file for testing.

Produces a mix of:
  - Normal lines with varied timestamp formats (ISO, slash, human, epoch)
  - Response times in ms, seconds, and bare integers
  - JSON-format lines
  - Lines with missing/dash status codes
  - Lines with extra trailing fields (user-agents, referrers)
  - Malformed lines: blank, stack traces, partial writes, noise
  - Lines that deviate in a realistic "someone changed the logging config" way

Usage:
    python scripts/generate_logs.py                      # 5 000 lines → sample.log
    python scripts/generate_logs.py --lines 100000       # large file
    python scripts/generate_logs.py --out custom.log
    python scripts/generate_logs.py --lines 200 --seed 7 # reproducible
"""

import random
import string
import json
import argparse
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Realistic data pools
# ---------------------------------------------------------------------------

METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
METHOD_WEIGHTS = [55, 20, 8, 7, 6, 2, 2]

PATHS = [
    "/api/users",
    "/api/users/{id}",
    "/api/users/{id}/profile",
    "/api/login",
    "/api/logout",
    "/api/refresh",
    "/api/products",
    "/api/products/{id}",
    "/api/products/{id}/reviews",
    "/api/orders",
    "/api/orders/{id}",
    "/api/orders/{id}/items",
    "/api/search",
    "/api/health",
    "/api/metrics",
    "/health",
    "/metrics",
    "/api/reports",
    "/api/reports/{id}/download",
    "/api/admin/users",
    "/api/upload",
    "/api/notifications",
    "/api/settings",
]

# (status_code, relative_weight)
STATUS_POOL = [
    (200, 55), (201, 8), (204, 4), (206, 2),
    (301, 1), (302, 1), (304, 3),
    (400, 5), (401, 4), (403, 2), (404, 7), (405, 1), (429, 2),
    (500, 4), (502, 1), (503, 1), (504, 1),
]
STATUSES, STATUS_WEIGHTS = zip(*STATUS_POOL)

# Realistic private-range IPs (a small set so some IPs stand out as heavy hitters)
ALL_IPS = (
    [f"192.168.1.{i}" for i in range(1, 25)]
    + [f"10.0.0.{i}" for i in range(1, 15)]
    + [f"172.16.0.{i}" for i in range(1, 8)]
)
# Weight a handful of IPs heavily to simulate real traffic skew
IP_WEIGHTS = [10 if i < 5 else 3 if i < 15 else 1 for i in range(len(ALL_IPS))]

USER_AGENTS = [
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'curl/7.88.1',
    'python-httpx/0.24.0',
    'axios/1.4.0',
    'PostmanRuntime/7.32.3',
    'Go-http-client/2.0',
]

REFERRERS = [
    "https://example.com/dashboard",
    "https://app.example.com/",
    "https://partner.example.net/link",
    "-",
]

STACK_TRACE_LINES = [
    "java.lang.NullPointerException: Cannot invoke method getId()",
    "\tat com.example.service.UserService.handleRequest(UserService.java:142)",
    "\tat com.example.web.ApiController.dispatch(ApiController.java:88)",
    "Traceback (most recent call last):",
    '  File "/app/handler.py", line 77, in handle',
    "    result = db.query(sql)",
    "psycopg2.OperationalError: server closed the connection unexpectedly",
    "WARN: connection pool exhausted, retrying in 500ms...",
    "ERROR: upstream timeout after 30000ms",
    "[GC pause (G1 Evacuation Pause) 512M->128M(1024M), 0.0823 secs]",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def random_path() -> str:
    p = random.choice(PATHS)
    return p.replace("{id}", str(random.randint(1, 99999)))


def random_response_ms() -> float:
    """Exponential distribution: most requests fast, occasional slow outliers."""
    ms = random.expovariate(1 / 180)
    return max(1.0, min(ms, 45_000.0))


def fmt_response_time(ms: float) -> str:
    """Vary response time format: ms, s, or bare integer."""
    fmt = random.choices(["ms", "s", "bare"], weights=[70, 15, 15])[0]
    if fmt == "ms":
        return f"{int(ms)}ms"
    if fmt == "s":
        return f"{ms / 1000:.3f}s"
    return str(int(ms))


def fmt_timestamp(dt: datetime) -> str:
    """Vary timestamp format: ISO, slash, human-readable, or Unix epoch."""
    fmt = random.choices(["iso", "slash", "human", "epoch"], weights=[60, 15, 15, 10])[0]
    if fmt == "iso":
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if fmt == "slash":
        return dt.strftime("%Y/%m/%d %H:%M:%S")
    if fmt == "human":
        return dt.strftime("%d-%b-%Y %H:%M:%S")
    return str(int(dt.timestamp()))


# ---------------------------------------------------------------------------
# Line generators
# ---------------------------------------------------------------------------

def gen_normal(dt: datetime, ip: str, method: str, path: str, status: int, ms: float) -> str:
    ts = fmt_timestamp(dt)
    rt = fmt_response_time(ms)
    line = f"{ts} {ip} {method} {path} {status} {rt}"

    # ~10% append a user-agent string
    if random.random() < 0.10:
        ua = random.choice(USER_AGENTS)
        line += f' "{ua}"'

    # ~5% also append a referrer
    if random.random() < 0.05:
        ref = random.choice(REFERRERS)
        line += f' "{ref}"'

    return line


def gen_json(dt: datetime, ip: str, method: str, path: str, status: int, ms: float) -> str:
    """JSON-formatted line as if someone swapped to structured logging mid-file."""
    obj = {
        "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ip":            ip,
        "method":        method,
        "path":          path,
        "status":        status,
        "response_time": fmt_response_time(ms),
    }
    # Occasionally use alternate key names to test flexibility
    if random.random() < 0.3:
        obj["uri"] = obj.pop("path")
    if random.random() < 0.3:
        obj["duration"] = obj.pop("response_time")
    return json.dumps(obj)


def gen_missing_status(dt: datetime, ip: str, method: str, path: str, ms: float) -> str:
    """
    Line where the status field is absent or replaced with '-'.

    Two variants are generated equally:
      - dash ('-') variant: parseable, status stored as None
      - omitted variant:    truly absent field; analyzer counts it as malformed,
                            exercising the graceful-skip path
    """
    ts = fmt_timestamp(dt)
    rt = fmt_response_time(ms)
    if random.random() < 0.5:
        return f"{ts} {ip} {method} {path} - {rt}"
    # Truly omit the status field — five-field line, no status token at all
    return f"{ts} {ip} {method} {path} {rt}"


def gen_malformed() -> str:
    """Realistic noise: blank lines, stack traces, partial writes, garbage, bad JSON."""
    choices = [
        "",                              # blank
        "",                              # extra blank weight
        random.choice(STACK_TRACE_LINES),
        # partial write — log line cut off mid-entry
        f"2024-03-15T{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}Z INCOMPLETE",
        # Apache-style combined log (different format entirely)
        (f"192.168.1.{random.randint(1,20)} - - "
         f"[15/Mar/2024:{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d} +0000] "
         f'"GET /legacy HTTP/1.1" 200 1234'),
        # Truncated / invalid JSON — exercises the malformed_json skip path
        random.choice([
            '{"timestamp": "2024-03-15T14:23:01Z", "ip": "10.0.0',   # cut off
            '{"method": "POST", "path": "/api/login"',                # no closing brace
            '{invalid json: true}',                                    # bad key quoting
        ]),
        # Random garbage
        "".join(random.choices(
            string.ascii_letters + string.digits + " /:.-_",
            k=random.randint(15, 80),
        )),
    ]
    return random.choice(choices)


# ---------------------------------------------------------------------------
# Main generator
# ---------------------------------------------------------------------------

def generate(n_lines: int, out_path: str, seed: int) -> None:
    random.seed(seed)

    # Inter-arrival mean = 1/3 s → 5 000 lines ≈ 28 min of traffic,
    # 100 000 lines ≈ 9 hours. Spread is proportional to n_lines.
    start = datetime(2024, 3, 15, 8, 0, 0, tzinfo=timezone.utc)
    dt = start

    with open(out_path, "w") as f:
        for _ in range(n_lines):
            # Time advances by a random inter-arrival gap (mean ≈ 0.33 s)
            dt += timedelta(seconds=random.expovariate(3))

            ip     = random.choices(ALL_IPS, weights=IP_WEIGHTS)[0]
            method = random.choices(METHODS, weights=METHOD_WEIGHTS)[0]
            path   = random_path()
            status = random.choices(STATUSES, weights=STATUS_WEIGHTS)[0]
            ms     = random_response_ms()

            roll = random.random()

            if roll < 0.07:           # ~7% truly malformed/noise
                line = gen_malformed()
            elif roll < 0.12:         # ~5% JSON-format lines
                line = gen_json(dt, ip, method, path, status, ms)
            elif roll < 0.14:         # ~2% missing status
                line = gen_missing_status(dt, ip, method, path, ms)
            else:                     # ~86% normal (with internal format variation)
                line = gen_normal(dt, ip, method, path, status, ms)

            f.write(line + "\n")

    print(f"Generated {n_lines:,} lines -> {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a synthetic web-server log file.")
    parser.add_argument("--lines", type=int, default=5_000, help="Number of log lines (default: 5000)")
    parser.add_argument("--out",   default="sample.log",   help="Output filename (default: sample.log)")
    parser.add_argument("--seed",  type=int, default=42,   help="Random seed for reproducibility (default: 42)")
    args = parser.parse_args()

    generate(args.lines, args.out, args.seed)


if __name__ == "__main__":
    main()
