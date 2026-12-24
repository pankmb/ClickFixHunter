import asyncio
import json
import os
import re
import sqlite3
from datetime import datetime, timezone, timedelta

import certstream
import requests
from playwright.async_api import async_playwright

# ==============================================================================
# CONFIGURATION (8GB RAM OPTIMIZED)
# ==============================================================================
DB_PATH = "clickfix_hunter.db"
HITS_FILE = "clickfix_hits.jsonl"
MAX_CONCURRENT_WORKERS = 2  # Strictly capped at 2 active workers for 8GB RAM

# Optional API Keys via environment variables (URLScan works without a key)
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "")

SHODAN_POLL_INTERVAL_SEC = 1800   # Poll Shodan every 30 minutes
URLSCAN_POLL_INTERVAL_SEC = 900   # Poll URLScan.io every 15 minutes
CRTSH_POLL_INTERVAL_SEC = 600     # Poll crt.sh every 10 minutes
HEARTBEAT_INTERVAL_SEC = 60       # Print live stats every 60 seconds

# Target TLDs and PaaS suffixes
TARGET_SUFFIXES = (
    ".sbs",
    ".pages.dev",
    ".workers.dev",
    ".vercel.app",
    ".netlify.app",
    ".chatgpt.site",
)

# High-volume infrastructure noise to drop immediately
NOISE_DOMAINS = (
    "cloudflaressl.com",
    "symauth.net",
    "amazontrust.com",
    "letsencrypt.org",
    "digicert.com",
    "sectigo.com",
    "pki.goog",
    "urlscan.io",
)

# Dual-OS Profiles to bypass OS-cloaked ClickFix gates
OS_PROFILES = [
    {
        "name": "Windows_11_Chrome",
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "platform": "Win32",
        "viewport": {"width": 1366, "height": 768},
    },
    {
        "name": "macOS_Sonoma_Safari",
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) "
            "Version/17.6 Safari/605.1.15"
        ),
        "platform": "MacIntel",
        "viewport": {"width": 1440, "height": 900},
    },
]

# ==============================================================================
# URLSCAN.IO PUBLIC SEARCH QUERIES (WITH AS13335 CLOUDFLARE EXCLUSIONS)
# ==============================================================================
URLSCAN_QUERIES = [
    # 1. Fake Cloudflare / CAPTCHA verification pages NOT hosted on Cloudflare AS13335
    'page.title:"Just a moment..." AND NOT page.asn:AS13335 AND NOT domain:cloudflare.com',
    'page.title:"Verify you are human" AND NOT page.asn:AS13335',
    'page.title:"Human Verification" AND NOT page.asn:AS13335',

    # 2. Fake Chrome / Browser update overlays
    'page.title:"Update Chrome" AND NOT domain:google.com',
    'page.title:"Chrome is out of date" AND NOT domain:google.com',

    # 3. Newly scanned .sbs & PaaS lures
    'domain:*.sbs AND (page.title:"Verify" OR page.title:"Update" OR page.title:"Captcha")',
    'domain:*.pages.dev AND (page.title:"Verify" OR page.title:"Human")',
    'domain:*.workers.dev AND (page.title:"Verify" OR page.title:"Human")',
]

# ==============================================================================
# SHODAN QUERIES (FREE-TIER COMPATIBLE + AUTO-FALLBACK)
# ==============================================================================
SHODAN_FREE_QUERIES = [
    'http.title:"Just a moment..." -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.title:"Verify you are human" -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.title:"Human Verification" -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.title:"Checking your browser" -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.title:"Update Chrome" -org:"Google LLC"',
    'http.title:"Browser Update"',
    'http.title:"Chrome Update"',
    'hostname:.sbs http.title:"Verify"',
    'hostname:.sbs http.title:"Update"',
    'hostname:.sbs http.title:"Captcha"',
    'hostname:.sbs "Verification ID"',
    '"navigator.clipboard.writeText" "powershell"',
    '"Verification ID:" "reCAPTCHA"',
]

SHODAN_PAID_QUERIES = [
    'http.favicon.hash:-723773908 -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.favicon.hash:631108382 -org:"Cloudflare" -org:"Cloudflare, Inc."',
    'http.favicon.hash:-1175420087 -org:"Google LLC"',
    'http.favicon.hash:708578229 http.title:"Update" -org:"Google LLC"',
    'http.favicon.hash:-682517035',   # Lunex Stealer panel
    'http.favicon.hash:-1575503644',  # Needle Stealer panel
    'http.html:"Verify you are human" http.html:"Win + R"',
]

# ==============================================================================
# TIGHTENED CLICKFIX DETONATION SIGNATURES (HIGH-SIGNAL ONLY)
# ==============================================================================
# Legitimate Cloudflare Turnstile pages are excluded via cdn-cgi/challenge-platform
# check below, AND we require explicit shell/clipboard/Run-dialog lure patterns.
CLOUDFLARE_LEGIT_MARKERS = (
    "/cdn-cgi/challenge-platform/",
    "window._cf_chl_opt",
    "challenges.cloudflare.com/turnstile",
)

CLICKFIX_STRONG_INDICATORS = [
    r"navigator\.clipboard\.writeText",
    r"document\.execCommand\(['\"]copy['\"]\)",
    r"Win\s*\+\s*R",
    r"Windows\s*Key\s*\+\s*R",
    r"CTRL\s*\+\s*V",
    r"mshta(?:\.exe)?\s+http",
    r"powershell(?:\.exe)?\s+.*(?:-enc|-e\s|-w\s+hidden|iex|invoke-expression|irm\s)",
    r"cmd(?:\.exe)?\s+/c\s+.*(?:curl|bitsadmin|certutil|mshta|powershell)",
    r"curl\s+-[fsSL]+\s+http.*\|\s*(?:ba)?sh",
    r"Verification\s*ID:\s*\d{4,6}",
]
COMPILED_STRONG_INDICATORS = [re.compile(pat, re.IGNORECASE) for pat in CLICKFIX_STRONG_INDICATORS]


# ==============================================================================
# DATABASE & QUEUE MANAGEMENT
# ==============================================================================
def init_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS seen_targets (
            target TEXT PRIMARY KEY,
            source TEXT,
            first_seen TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            stage INTEGER NOT NULL,
            due_at TEXT NOT NULL,
            status TEXT DEFAULT 'pending'
        )
        """
    )
    conn.commit()
    return conn


def filter_target(raw_domain: str) -> bool:
    if not raw_domain:
        return False
    d = raw_domain.lower().strip().lstrip("*.")
    if any(noise in d for noise in NOISE_DOMAINS):
        return False
    return d.endswith(TARGET_SUFFIXES)


def enqueue_target_stages(db_conn, target: str, source: str = "certstream", immediate_only: bool = False):
    clean_target = target.lower().strip().lstrip("*.")
    if not clean_target or any(noise in clean_target for noise in NOISE_DOMAINS):
        return

    now = datetime.now(timezone.utc)

    cur = db_conn.execute("SELECT 1 FROM seen_targets WHERE target = ?", (clean_target,))
    if cur.fetchone():
        return  # Already queued or scanned

    db_conn.execute(
        "INSERT INTO seen_targets (target, source, first_seen) VALUES (?, ?, ?)",
        (clean_target, source, now.isoformat()),
    )

    # Staged delays defeat T+0 cloaking where threat actors enable the lure 15-60m after cert issuance
    delays = [0] if immediate_only else [0, 15, 60]
    for stage_idx, mins in enumerate(delays):
        due_time = (now + timedelta(minutes=mins)).isoformat()
        db_conn.execute(
            "INSERT INTO scan_tasks (target, stage, due_at, status) VALUES (?, ?, ?, 'pending')",
            (clean_target, stage_idx, due_time),
        )
    db_conn.commit()


def claim_single_due_task(db_conn):
    """Claims at most ONE due task atomically so Running count never exceeds active workers."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cur = db_conn.execute(
        """
        SELECT id, target, stage FROM scan_tasks
        WHERE status = 'pending' AND due_at <= ?
        ORDER BY due_at ASC LIMIT 1
        """,
        (now_iso,),
    )
    row = cur.fetchone()
    if row:
        db_conn.execute("UPDATE scan_tasks SET status = 'running' WHERE id = ?", (row[0],))
        db_conn.commit()
    return row


def mark_task_done(db_conn, task_id: int):
    db_conn.execute("UPDATE scan_tasks SET status = 'done' WHERE id = ?", (task_id,))
    db_conn.commit()


# ==============================================================================
# PLAYWRIGHT SCANNER WITH HTTP/HTTPS FALLBACK & CLIPBOARD HOOK
# ==============================================================================
async def scan_with_profile(browser, target: str, profile: dict):
    context = await browser.new_context(
        user_agent=profile["user_agent"],
        viewport=profile["viewport"],
        ignore_https_errors=True,
    )

    # Hook clipboard writes before any page JS executes
    await context.add_init_script(
        """
        window.__capturedClipboard = [];
        if (navigator.clipboard && navigator.clipboard.writeText) {
            const origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
            navigator.clipboard.writeText = async (text) => {
                window.__capturedClipboard.push(String(text));
                return origWriteText(text).catch(() => {});
            };
        }
        """
    )

    page = await context.new_page()

    # Block heavy media/fonts to conserve RAM and speed up scans
    await page.route(
        "**/*",
        lambda route: route.abort()
        if route.request.resource_type in ("image", "media", "font")
        else route.continue_(),
    )

    # Build candidate URLs (HTTPS first, fallback to HTTP)
    if target.startswith(("http://", "https://")):
        candidate_urls = [target]
    else:
        candidate_urls = [f"https://{target}", f"http://{target}"]

    final_url = None
    html_content = ""
    page_title = ""

    for url in candidate_urls:
        try:
            resp = await page.goto(url, timeout=15000, wait_until="domcontentloaded")
            if resp and resp.status < 500:
                await page.wait_for_timeout(2500)  # Let delayed JS lures render
                final_url = page.url
                html_content = await page.content()
                page_title = await page.title()
                break
        except Exception:
            continue

    if not final_url or not html_content:
        await context.close()
        return None

    # Skip genuine Cloudflare Turnstile / Managed Challenge pages
    if any(marker in html_content for marker in CLOUDFLARE_LEGIT_MARKERS):
        await context.close()
        return None

    # Attempt clicking fake CAPTCHA checkboxes to trigger clipboard hijacks
    try:
        checkbox = page.locator("input[type='checkbox'], .recaptcha-checkbox, #verify-btn, button").first
        if await checkbox.count() > 0:
            await checkbox.click(timeout=2000)
            await page.wait_for_timeout(1000)
    except Exception:
        pass

    captured_clipboard = await page.evaluate("window.__capturedClipboard || []")
    await context.close()

    # Evaluate hits against strong ClickFix indicators
    matched_rules = []
    for regex in COMPILED_STRONG_INDICATORS:
        if regex.search(html_content):
            matched_rules.append(regex.pattern)

    # Require either captured clipboard payload OR >= 2 strong ClickFix lure indicators
    if captured_clipboard or len(matched_rules) >= 2:
        return {
            "url": final_url,
            "os_profile": profile["name"],
            "title": page_title,
            "captured_clipboard": captured_clipboard,
            "matched_indicators": matched_rules,
        }

    return None


async def inspect_target_dual_os(browser, target: str, stage: int):
    stage_labels = ["T+0m", "T+15m", "T+60m"]
    for profile in OS_PROFILES:
        result = await scan_with_profile(browser, target, profile)
        if result:
            alert = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "scan_stage": stage_labels[stage] if stage < len(stage_labels) else f"stage_{stage}",
                "target": target,
                **result,
            }
            print(f"\n[!] CLICKFIX HIT ({alert['scan_stage']} | {profile['name']}): {target}", flush=True)
            print(json.dumps(alert, indent=2), flush=True)
            with open(HITS_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
            break  # Stop scanning second OS once confirmed malicious


# ==============================================================================
# HARVESTERS: CERTSTREAM, CRT.SH, URLSCAN.IO, AND SHODAN API
# ==============================================================================
def certstream_callback(message, context, db_conn):
    if message.get("message_type") == "certificate_update":
        all_domains = message.get("data", {}).get("leaf_cert", {}).get("all_domains", [])
        for domain in all_domains:
            if filter_target(domain):
                enqueue_target_stages(db_conn, domain, source="certstream", immediate_only=False)


async def crtsh_poller_loop(db_conn):
    """Fallback CT log poller for .sbs in case CertStream drops or lags."""
    loop = asyncio.get_running_loop()
    while True:
        try:
            def _fetch_crtsh():
                r = requests.get(
                    "https://crt.sh/?q=%25.sbs&output=json",
                    timeout=35,
                    headers={"User-Agent": "ClickFixHunter/4.5"},
                )
                return r.json() if r.status_code == 200 else []

            entries = await loop.run_in_executor(None, _fetch_crtsh)
            added = 0
            for entry in entries[:250]:
                name_val = entry.get("name_value", "")
                for line in name_val.splitlines():
                    if filter_target(line):
                        enqueue_target_stages(db_conn, line, source="crt.sh", immediate_only=False)
                        added += 1
            if added:
                print(f"[*] crt.sh poller processed {added} .sbs candidates.", flush=True)
        except Exception as e:
            print(f"[!] crt.sh poller timeout/error (will retry): {e}", flush=True)

        await asyncio.sleep(CRTSH_POLL_INTERVAL_SEC)


async def urlscan_harvester_loop(db_conn):
    """Queries URLScan.io public Search API for ClickFix lures (works without an API key)."""
    loop = asyncio.get_running_loop()
    headers = {"User-Agent": "ClickFixHunter/4.5"}
    if URLSCAN_API_KEY:
        headers["API-Key"] = URLSCAN_API_KEY

    while True:
        print(f"[*] Running URLScan.io public sweep ({len(URLSCAN_QUERIES)} queries)...", flush=True)
        for query in URLSCAN_QUERIES:
            try:
                def _query_urlscan(q):
                    url = "https://urlscan.io/api/v1/search/"
                    params = {"q": q, "size": 50}
                    r = requests.get(url, params=params, headers=headers, timeout=35)
                    return r.status_code, (r.json() if r.status_code == 200 else {})

                status_code, data = await loop.run_in_executor(None, _query_urlscan, query)
                if status_code == 429:
                    print("[!] URLScan.io rate limit hit (429) — backing off until next cycle.", flush=True)
                    break

                results = data.get("results", [])
                for item in results:
                    page_info = item.get("page", {})
                    task_info = item.get("task", {})
                    candidate_url = page_info.get("url") or task_info.get("url")
                    candidate_domain = page_info.get("domain") or task_info.get("domain")

                    target = candidate_url if candidate_url else candidate_domain
                    if target:
                        enqueue_target_stages(db_conn, target, source="urlscan", immediate_only=True)

                await asyncio.sleep(3.0)  # Respect public search rate limits
            except Exception as e:
                print(f"[!] URLScan.io query timeout/error ({query}): {e}", flush=True)

        await asyncio.sleep(URLSCAN_POLL_INTERVAL_SEC)


async def shodan_harvester_loop(db_conn):
    """Queries Shodan using free-tier queries and auto-skips paid filters on 403."""
    if not SHODAN_API_KEY:
        print("[!] SHODAN_API_KEY not set — skipping Shodan harvester module.", flush=True)
        return

    loop = asyncio.get_running_loop()
    paid_filters_allowed = True

    while True:
        active_queries = list(SHODAN_FREE_QUERIES)
        if paid_filters_allowed:
            active_queries.extend(SHODAN_PAID_QUERIES)

        print(f"[*] Running Shodan sweep ({len(active_queries)} queries)...", flush=True)
        for query in active_queries:
            try:
                def _query_shodan(q):
                    url = "https://api.shodan.io/shodan/host/search"
                    params = {"key": SHODAN_API_KEY, "query": q, "minify": True}
                    r = requests.get(url, params=params, timeout=30)
                    return r.status_code, (r.json() if r.status_code == 200 else {})

                status_code, data = await loop.run_in_executor(None, _query_shodan, query)
                if status_code == 403:
                    if paid_filters_allowed:
                        print("[*] Shodan free-tier key detected — switching strictly to free-tier queries.", flush=True)
                        paid_filters_allowed = False
                    await asyncio.sleep(1.5)
                    continue

                matches = data.get("matches", [])
                for match in matches:
                    ip_str = match.get("ip_str")
                    port = match.get("port", 80)
                    hostnames = match.get("hostnames", [])
                    ssl_info = match.get("ssl")

                    if hostnames:
                        for host in hostnames:
                            enqueue_target_stages(db_conn, host, source="shodan_host", immediate_only=True)
                    elif ip_str:
                        scheme = "https" if (ssl_info or port in (443, 8443)) else "http"
                        raw_url = f"{scheme}://{ip_str}:{port}"
                        enqueue_target_stages(db_conn, raw_url, source="shodan_ip", immediate_only=True)

                await asyncio.sleep(1.5)  # Respect Shodan 1 req/sec rate limit
            except Exception as e:
                print(f"[!] Shodan query error ({query}): {e}", flush=True)

        await asyncio.sleep(SHODAN_POLL_INTERVAL_SEC)


# ==============================================================================
# HEARTBEAT MONITOR & TRUE 2-WORKER POOL
# ==============================================================================
async def heartbeat_loop(db_conn):
    """Prints live harvester, queue, and detonation counts every 60 seconds."""
    while True:
        await asyncio.sleep(HEARTBEAT_INTERVAL_SEC)
        try:
            now_local = datetime.now().strftime("%H:%M:%S")
            now_utc_iso = datetime.now(timezone.utc).isoformat()

            src_rows = db_conn.execute(
                "SELECT source, COUNT(*) FROM seen_targets GROUP BY source"
            ).fetchall()
            src_dict = dict(src_rows)
            total_targets = sum(src_dict.values())
            src_summary = (
                f"CS:{src_dict.get('certstream', 0)} | "
                f"crt.sh:{src_dict.get('crt.sh', 0)} | "
                f"URLScan:{src_dict.get('urlscan', 0)} | "
                f"Shodan:{src_dict.get('shodan_host', 0) + src_dict.get('shodan_ip', 0)}"
            )

            task_rows = db_conn.execute(
                "SELECT status, COUNT(*) FROM scan_tasks GROUP BY status"
            ).fetchall()
            task_dict = dict(task_rows)

            due_now = db_conn.execute(
                "SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending' AND due_at <= ?",
                (now_utc_iso,),
            ).fetchone()[0]

            hits_count = 0
            if os.path.exists(HITS_FILE):
                with open(HITS_FILE, "r", encoding="utf-8") as f:
                    hits_count = sum(1 for line in f if line.strip())

            print(
                f"[{now_local}] HEARTBEAT | Targets: {total_targets} ({src_summary}) | "
                f"Queue -> DueNow: {due_now}, Scheduled: {task_dict.get('pending', 0)}, "
                f"Running: {task_dict.get('running', 0)}/{MAX_CONCURRENT_WORKERS}, "
                f"Done: {task_dict.get('done', 0)} | HITS: {hits_count}",
                flush=True,
            )
        except Exception as e:
            print(f"[!] Heartbeat error: {e}", flush=True)


async def worker_loop(worker_id: int, browser, db_conn, db_lock: asyncio.Lock):
    """Dedicated worker loop: strictly 1 task per worker (2 workers = max 2 running)."""
    while True:
        async with db_lock:
            task = claim_single_due_task(db_conn)

        if not task:
            await asyncio.sleep(2)
            continue

        task_id, target, stage = task
        try:
            await inspect_target_dual_os(browser, target, stage)
        except Exception as e:
            print(f"[!] Worker-{worker_id} error on {target}: {e}", flush=True)
        finally:
            async with db_lock:
                mark_task_done(db_conn, task_id)


async def main():
    db_conn = init_db()
    # Reset any orphaned running tasks from an interrupted previous run
    db_conn.execute("UPDATE scan_tasks SET status = 'pending' WHERE status = 'running'")
    db_conn.commit()

    db_lock = asyncio.Lock()
    loop = asyncio.get_running_loop()

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-sandbox",
            ],
        )
        print("[*] ClickFix Hunter v4.5 Active (8GB RAM | 2-Worker Cap | Anti-FP | URLScan + Shodan | 60s Heartbeat)", flush=True)
        print(f"[*] Hits will save to {os.path.abspath(HITS_FILE)}", flush=True)

        # Spawn strictly MAX_CONCURRENT_WORKERS (2) dedicated scan workers
        for worker_id in range(1, MAX_CONCURRENT_WORKERS + 1):
            asyncio.create_task(worker_loop(worker_id, browser, db_conn, db_lock))

        # Launch background harvesters & heartbeat
        asyncio.create_task(crtsh_poller_loop(db_conn))
        asyncio.create_task(urlscan_harvester_loop(db_conn))
        asyncio.create_task(shodan_harvester_loop(db_conn))
        asyncio.create_task(heartbeat_loop(db_conn))

        # Blocking CertStream loop in executor with auto-reconnect
        while True:
            try:
                await loop.run_in_executor(
                    None,
                    lambda: certstream.listen_for_events(
                        lambda msg, ctx: certstream_callback(msg, ctx, db_conn),
                        url="wss://certstream.calidog.io/",
                    ),
                )
            except Exception as e:
                print(f"[!] CertStream disconnected ({e}), reconnecting in 5s...", flush=True)
                await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(main())
