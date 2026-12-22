import asyncio
import base64
import json
import os
import random
import re
import sqlite3
import string
import struct
import time
import urllib.request
from datetime import datetime, timezone
import certstream
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from playwright.async_api import async_playwright
from deobfuscator import analyze_payloads

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "clickfix_queue.db")
HITS_PATH = os.path.join(BASE_DIR, "clickfix_hits.jsonl")

# --- 8 GB RAM TUNING PARAMETERS ---
MAX_CONCURRENT_WORKERS = 3
MAX_PENDING_QUEUE_SIZE = 5000
SCAN_DELAYS_SECONDS = [0, 900, 3600]  # T+0m, T+15m, T+60m

# Optional: Set residential proxy here (e.g., "http://user:pass@gate.provider.com:7777")
PROXY_SERVER = None

CERT_COUNTER = 0
PAAS_PROBED_COUNTER = 0
DEBUG_SAMPLE_PRINTED = False

LURE_KEYWORDS = re.compile(
    r"(verify|captcha|cloudflare|human|check|robot|meet|zoom|teams|webex|fix|update|"
    r"auth|browser|session|support|booking|invoice|doc|pdf|drive|wallet|connect|patch|driver|"
    r"claude|notebooklm|chatgpt|gemini|cursor|copilot|turnstile)",
    re.IGNORECASE,
)

HIGH_SIGNAL_KEYWORDS = re.compile(
    r"(verify|captcha|cloudflare|human|robot|meet|zoom|fix|browser|auth|check|turnstile|claude|invoice)",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = (
    ".top", ".xyz", ".click", ".icu", ".vip", ".sbs", ".shop",
    ".online", ".site", ".cfd", ".buzz", ".live", ".tech", ".store", ".pro"
)

MAINSTREAM_TLDS = (".com", ".net", ".org", ".io", ".co", ".app", ".dev", ".us", ".uk", ".in")

# --- EXPANDED 2026 DOM & LURE SIGNATURES ---
DOM_INDICATORS = [
    # Classic Win+R
    "windows + r", "win + r", "windows key + r", "win key + r", "⊞ + r", "⊞+r", "run dialog",
    # FileFix 1.0 (Explorer Address Bar)
    "file explorer", "windows + e", "win + e", "ctrl + l", "alt + d", "address bar",
    # FileFix 2.0 (Ctrl+S Save-As HTML MoTW Bypass) & Fullscreen Fake Updates
    "ctrl + s", "ctrl+s", "save page as", "save as", "webpage, complete",
    "rename the file", "open the downloaded file", "requestfullscreen",
    # Win+X / Terminal
    "windows + x", "win + x", "open powershell", "open terminal", "command prompt",
    # Paste & Execute
    "ctrl + v", "ctrl+v", "paste the", "press enter", "hit enter",
    # Browser DevTools & Address-Bar javascript: Self-XSS
    "ctrl + shift + i", "ctrl + shift + j", "f12", "allow pasting", "developer tools",
    "javascript:", "paste into address bar", "paste in the address bar",
    # macOS & Linux Terminal
    "command + space", "cmd + space", "⌘ + space", "command + v", "cmd + v", "press return",
    "ctrl + alt + t", "ctrl + shift + v",
    # Clipboard APIs
    "navigator.clipboard.writetext", "navigator.clipboard.write", "clipboarditem",
    "execcommand('copy')", 'execcommand("copy")',
]

# --- EXPANDED PAYLOAD & EXECUTION SIGNATURES ---
PAYLOAD_INDICATORS = [
    "mshta", "powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "conhost",
    "rundll32", "regsvr32", "wscript", "cscript", "bitsadmin", "certutil",
    "msiexec", "forfiles", "pcalua", "curl ", "wget ", "irm ", "iex(", "iex ",
    "invoke-expression", "invoke-webrequest", "-enc ", "-encodedcommand",
    "\\\\", "webdav", "@ssl", "osascript", "/bin/bash", "/bin/sh", "zsh -c",
    "bash -c", "base64 -d", "xattr -c", "chmod +x", "document.cookie", "localstorage",
    "javascript:", "eth_call",
]

# --- ETHERHIDING BLOCKCHAIN RPC ENDPOINTS ---
ETHERHIDING_RPC_DOMAINS = (
    "polygon-rpc.com", "rpc.ankr.com", "drpc.org", "publicnode.com",
    "bsc-dataseed", "binance.org", "infura.io", "alchemy.com", "llamarpc.com",
)

OS_PROFILES = [
    {
        "name": "Windows_11_Chrome",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        "platform": "Win32",
    },
    {
        "name": "macOS_Safari",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
        "platform": "MacIntel",
    },
]

SEARCH_REFERERS = [
    "https://www.google.com/",
    "https://www.bing.com/",
    "https://duckduckgo.com/",
]

# --- SQLITE DELAYED SCHEDULER ---
def init_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scan_tasks ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "domain TEXT NOT NULL, "
        "stage INTEGER NOT NULL, "
        "run_at REAL NOT NULL, "
        "status TEXT DEFAULT 'pending', "
        "UNIQUE(domain, stage))"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_run_at ON scan_tasks (status, run_at)")
    conn.commit()
    return conn

def enqueue_domain_stages(db_conn, domain: str, immediate_only: bool = False):
    now = time.time()
    delays = [0] if immediate_only else SCAN_DELAYS_SECONDS
    try:
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending'")
        if cur.fetchone()[0] >= MAX_PENDING_QUEUE_SIZE:
            return
        for idx, delay in enumerate(delays):
            cur.execute(
                "INSERT OR IGNORE INTO scan_tasks (domain, stage, run_at) VALUES (?, ?, ?)",
                (domain, idx, now + delay),
            )
        db_conn.commit()
    except Exception:
        pass

def fetch_due_tasks(db_conn, limit: int = 10) -> list[tuple]:
    now = time.time()
    cur = db_conn.cursor()
    cur.execute(
        "SELECT id, domain, stage FROM scan_tasks WHERE status = 'pending' AND run_at <= ? ORDER BY run_at ASC LIMIT ?",
        (now, limit),
    )
    rows = cur.fetchall()
    if rows:
        ids = [(r[0],) for r in rows]
        cur.executemany("UPDATE scan_tasks SET status = 'running' WHERE id = ?", ids)
        db_conn.commit()
    return rows

def mark_task_done(db_conn, task_id: int):
    db_conn.execute("DELETE FROM scan_tasks WHERE id = ?", (task_id,))
    db_conn.commit()

# --- DOMAIN FILTER (WITH EXPANDED INFRASTRUCTURE NOISE EXCLUSIONS) ---
def filter_domain(domain: str) -> bool:
    domain = domain.lower().lstrip("*.")
    if len(domain) > 65 or domain.count(".") > 3:
        return False

    if any(ignore in domain for ignore in [
        "amazonaws.com", "aws.dev", "azurewebsites.net", "cloudfront.net", "akamaized.net",
        "fastly.net", "googleusercontent.com", "gstatic.com", "microsoft.com",
        "google.com", "apple.com", "cloudflare.com", "github.io", "gitlab.io",
        "pki.goog", "letsencrypt.org", "digicert.com", "sectigo.com", "globalsign.com",
        "amazontrust.com", "sfdc.net", "salesforce.com", "symauth.net", "verisign.com",
        "office.com", "live.com", "outlook.com", "bing.com", "yahoo.com",
    ]):
        return False

    if domain.endswith(SUSPICIOUS_TLDS) and LURE_KEYWORDS.search(domain):
        return True

    if domain.endswith(MAINSTREAM_TLDS) and HIGH_SIGNAL_KEYWORDS.search(domain):
        return True

    if any(k in domain for k in [
        "verify-human", "cloudflare-check", "captcha-verify", "browser-fix",
        "human-check", "security-verify", "robot-check", "meet-join", "zoom-update",
        "verify-account", "captcha-check", "human-verify", "cf-verify", "turnstile-check",
    ]):
        return True

    return False

# --- STEALTH + ETHERHIDING + CLIPBOARD PLAYWRIGHT DETONATION ---
async def scan_with_profile(browser, domain: str, profile: dict) -> dict | None:
    url = f"https://{domain}"
    context_kwargs = {
        "user_agent": profile["user_agent"],
        "viewport": {"width": 1366, "height": 768},
        "locale": "en-US",
        "timezone_id": "America/New_York",
        "permissions": ["clipboard-read", "clipboard-write"],
        "extra_http_headers": {
            "Referer": random.choice(SEARCH_REFERERS),
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
        },
    }
    if PROXY_SERVER:
        context_kwargs["proxy"] = {"server": PROXY_SERVER}

    context = await browser.new_context(**context_kwargs)

    # Block heavy assets to save RAM on 8GB Windows 10
    await context.route(
        "**/*",
        lambda route: route.abort()
        if route.request.resource_type in {"image", "media", "font"}
        else route.continue_(),
    )

    page = await context.new_page()

    # Track redirects, TDS hops, and EtherHiding smart contract RPC calls
    redirect_chain = []
    etherhiding_hits = []

    def on_response(resp):
        try:
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location", "")
                if loc:
                    redirect_chain.append(f"{resp.status} -> {loc}")
        except Exception:
            pass

    async def on_request(req):
        try:
            req_url = req.url.lower()
            if any(rpc in req_url for rpc in ETHERHIDING_RPC_DOMAINS):
                post_data = req.post_data or ""
                if "eth_call" in post_data or "eth_getcode" in post_data:
                    etherhiding_hits.append({"rpc_url": req.url, "payload": post_data[:300]})
        except Exception:
            pass

    page.on("response", on_response)
    page.on("request", lambda req: asyncio.create_task(on_request(req)))

    # Anti-cloaking stealth + Multi-API clipboard hook + fetch/XHR hook
    init_js = (
        f"Object.defineProperty(navigator, 'platform', {{ get: () => '{profile['platform']}' }});\n"
        "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });\n"
        "Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });\n"
        "Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });\n"
        "window.chrome = window.chrome || { runtime: {} };\n"
        "window.__capturedClipboard = [];\n"
        "if (navigator.clipboard && navigator.clipboard.writeText) {\n"
        "    const origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);\n"
        "    navigator.clipboard.writeText = async (text) => {\n"
        "        window.__capturedClipboard.push(String(text));\n"
        "        return origWriteText(text);\n"
        "    };\n"
        "}\n"
        "if (navigator.clipboard && navigator.clipboard.write) {\n"
        "    const origWrite = navigator.clipboard.write.bind(navigator.clipboard);\n"
        "    navigator.clipboard.write = async (items) => {\n"
        "        try {\n"
        "            for (const item of items) {\n"
        "                if (item.types.includes('text/plain')) {\n"
        "                    const blob = await item.getType('text/plain');\n"
        "                    window.__capturedClipboard.push(await blob.text());\n"
        "                }\n"
        "            }\n"
        "        } catch (e) {}\n"
        "        return origWrite(items);\n"
        "    };\n"
        "}\n"
        "const origExecCommand = document.execCommand.bind(document);\n"
        "document.execCommand = (commandId, showUI, value) => {\n"
        "    if (String(commandId).toLowerCase() === 'copy') {\n"
        "        const selected = window.getSelection().toString();\n"
        "        const activeEl = document.activeElement;\n"
        "        const activeVal = activeEl && activeEl.value ? activeEl.value : '';\n"
        "        if (selected) window.__capturedClipboard.push(selected);\n"
        "        if (activeVal) window.__capturedClipboard.push(activeVal);\n"
        "    }\n"
        "    return origExecCommand(commandId, showUI, value);\n"
        "};\n"
    )
    await page.add_init_script(init_js)

    try:
        response = await page.goto(url, timeout=12000, wait_until="domcontentloaded")
        if not response or response.status >= 400:
            return None

        # Simulate brief human mouse movement to bypass basic bot checks
        try:
            await page.mouse.move(random.randint(100, 500), random.randint(100, 400))
        except Exception:
            pass

        await page.wait_for_timeout(2200)

        for selector in [
            "text=/verify/i", "text=/human/i", "text=/robot/i",
            "text=/continue/i", "text=/fix/i", "text=/copy/i",
            "text=/update/i", "text=/install/i",
            "input[type='checkbox']", "button", "[role='button']"
        ]:
            try:
                el = page.locator(selector).first
                if await el.is_visible(timeout=300):
                    await el.click(timeout=600)
                    await page.wait_for_timeout(700)
            except Exception:
                pass

        html_content = (await page.content()).lower()
        hidden_inputs = await page.evaluate(
            """() => Array.from(document.querySelectorAll('textarea, input[type="text"], input[type="hidden"], code, pre'))
                       .map(el => el.value || el.innerText || '')
                       .filter(val => val.length > 10)"""
        )
        captured_js_clipboard = await page.evaluate("window.__capturedClipboard")
        actual_clipboard = await page.evaluate("navigator.clipboard.readText().catch(() => '')")

        clipboard_list = list(set(captured_js_clipboard + ([actual_clipboard] if actual_clipboard else [])))
        all_strings = list(set(clipboard_list + hidden_inputs))

        matched_dom = [ind for ind in DOM_INDICATORS if ind in html_content]
        matched_payload = [
            ind for ind in PAYLOAD_INDICATORS
            if any(ind in s.lower() for s in all_strings) or ind in html_content
        ]

        # Classify detected ClickFix / FileFix variant
        variant = "ClickFix (Generic)"
        if any(k in matched_dom for k in ["ctrl + s", "ctrl+s", "save page as", "webpage, complete", "rename the file"]):
            variant = "FileFix 2.0 (Save-As MoTW Bypass)"
        elif any(k in matched_dom for k in ["file explorer", "windows + e", "win + e", "ctrl + l", "alt + d", "address bar"]):
            variant = "FileFix 1.0 (Explorer Address Bar)"
        elif any(k in matched_dom for k in ["javascript:", "paste into address bar", "paste in the address bar"]):
            variant = "Address-Bar javascript: Self-XSS"
        elif any(k in matched_dom for k in ["command + space", "cmd + space", "⌘ + space", "command + v", "cmd + v"]):
            variant = "macOS Terminal ClickFix"
        elif any(k in matched_dom for k in ["ctrl + shift + i", "ctrl + shift + j", "f12", "allow pasting"]):
            variant = "Browser DevTools Self-XSS"
        elif any(k in matched_dom for k in ["windows + x", "win + x", "open powershell", "open terminal"]):
            variant = "Win+X Terminal ClickFix"
        elif any(k in matched_dom for k in ["windows + r", "win + r", "windows key + r", "run dialog"]):
            variant = "Classic Win+R Run Dialog ClickFix"
        elif etherhiding_hits:
            variant = "EtherHiding Blockchain C2 Loader"

        is_hit = (
            (matched_dom and matched_payload)
            or len(matched_dom) >= 2
            or bool(captured_js_clipboard)
            or bool(etherhiding_hits)
        )

        if is_hit:
            ioc_analysis = analyze_payloads(all_strings)
            return {
                "variant": variant,
                "os_profile": profile["name"],
                "final_url": page.url,
                "redirect_chain": redirect_chain,
                "etherhiding_rpc_calls": etherhiding_hits,
                "matched_dom": matched_dom,
                "matched_payload": matched_payload,
                "captured_clipboard": clipboard_list,
                "deobfuscated_analysis": ioc_analysis,
            }
    except Exception:
        pass
    finally:
        await context.close()
    return None

async def inspect_domain_dual_os(browser, domain: str, stage: int):
    stage_labels = ["T+0m", "T+15m", "T+60m"]
    for profile in OS_PROFILES:
        result = await scan_with_profile(browser, domain, profile)
        if result:
            alert = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "scan_stage": stage_labels[stage] if stage < len(stage_labels) else f"stage_{stage}",
                "domain": domain,
                **result,
            }
            print(f"\n[!] CLICKFIX HIT [{alert['variant']}] ({alert['scan_stage']} | {profile['name']}): {domain}", flush=True)
            print(json.dumps(alert, indent=2), flush=True)
            with open(HITS_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
            break

async def scheduler_loop(browser, db_conn):
    sem = asyncio.Semaphore(MAX_CONCURRENT_WORKERS)

    async def run_single_task(task_id: int, domain: str, stage: int):
        async with sem:
            try:
                stage_label = ["T+0m", "T+15m", "T+60m"][stage] if stage < 3 else f"stage_{stage}"
                print(f"[~] Scanning ({stage_label}): {domain}", flush=True)
                await inspect_domain_dual_os(browser, domain, stage)
            finally:
                mark_task_done(db_conn, task_id)

    while True:
        due_tasks = fetch_due_tasks(db_conn, limit=MAX_CONCURRENT_WORKERS * 2)
        if due_tasks:
            for task_id, domain, stage in due_tasks:
                asyncio.create_task(run_single_task(task_id, domain, stage))
        else:
            pending = db_conn.execute("SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending'").fetchone()[0]
            print(
                f"[.] Alive | CT Certs: {CERT_COUNTER} | PaaS Probed: {PAAS_PROBED_COUNTER} | Pending scans: {pending}",
                flush=True,
            )
        await asyncio.sleep(10)

# --- 1. CERTSTREAM LISTENER ---
def certstream_callback(message, context, db_conn):
    global CERT_COUNTER
    if message["message_type"] == "certificate_update":
        CERT_COUNTER += 1
        all_domains = message["data"]["leaf_cert"]["all_domains"]
        for domain in all_domains:
            if filter_domain(domain):
                clean_domain = domain.lower().lstrip("*.")
                enqueue_domain_stages(db_conn, clean_domain)

# --- 2. DIRECT RFC 6962 CT LOG POLLER ---
def _parse_x509_san_domains(der_cert: bytes) -> list[str]:
    domains = set()
    try:
        cert = x509.load_der_x509_certificate(der_cert)
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for name in san.value.get_values_for_type(x509.DNSName):
                domains.add(name.lower().lstrip("*."))
        except Exception:
            pass
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            val = attr.value.lower().lstrip("*.")
            if "." in val and " " not in val:
                domains.add(val)
    except Exception:
        pass
    return list(domains)

def extract_domains_from_ct_entry(entry: dict) -> list[str]:
    try:
        leaf_bytes = base64.b64decode(entry.get("leaf_input", ""))
        if len(leaf_bytes) < 15:
            return []
        entry_type = struct.unpack("!H", leaf_bytes[10:12])[0]
        if entry_type == 0:
            cert_len = int.from_bytes(leaf_bytes[12:15], "big")
            der_cert = leaf_bytes[15 : 15 + cert_len]
            return _parse_x509_san_domains(der_cert)
        elif entry_type == 1:
            extra_bytes = base64.b64decode(entry.get("extra_data", ""))
            if len(extra_bytes) >= 3:
                cert_len = int.from_bytes(extra_bytes[0:3], "big")
                der_cert = extra_bytes[3 : 3 + cert_len]
                return _parse_x509_san_domains(der_cert)
    except Exception:
        pass
    return []

def discover_active_ct_logs() -> list[str]:
    fallback_logs = [
        "https://ct.cloudflare.com/logs/nimbus2026/ct/v1",
        "https://ct.cloudflare.com/logs/nimbus2027/ct/v1",
    ]
    try:
        req = urllib.request.Request(
            "https://www.gstatic.com/ct/log_list/v3/log_list.json",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        data = json.loads(urllib.request.urlopen(req, timeout=10).read().decode("utf-8"))
        discovered = []
        for op in data.get("operators", []):
            for log in op.get("logs", []):
                if "usable" in log.get("state", {}) and "url" in log:
                    url = log["url"].rstrip("/") + "/ct/v1"
                    if "googleapis.com" not in url:
                        discovered.append(url)
        if discovered:
            print(f"[i] Discovered {len(discovered)} live RFC 6962 CT logs", flush=True)
            return discovered[:8]
    except Exception:
        pass
    return fallback_logs

async def direct_ct_log_poller(db_conn):
    global CERT_COUNTER, DEBUG_SAMPLE_PRINTED
    loop = asyncio.get_running_loop()
    ct_logs = await loop.run_in_executor(None, discover_active_ct_logs)
    log_idx = 0

    while True:
        base_url = ct_logs[log_idx % len(ct_logs)]
        log_idx += 1
        try:
            sth_req = urllib.request.Request(f"{base_url}/get-sth", headers={"User-Agent": "Mozilla/5.0"})
            sth_raw = await loop.run_in_executor(
                None, lambda: urllib.request.urlopen(sth_req, timeout=10).read().decode("utf-8")
            )
            tree_size = json.loads(sth_raw).get("tree_size", 0)
            if tree_size > 1100:
                target_end = tree_size - 1
                cur_start = tree_size - 1000
                queued = 0
                batch_certs = 0

                while cur_start <= target_end:
                    ent_req = urllib.request.Request(
                        f"{base_url}/get-entries?start={cur_start}&end={target_end}",
                        headers={"User-Agent": "Mozilla/5.0"},
                    )
                    ent_raw = await loop.run_in_executor(
                        None, lambda: urllib.request.urlopen(ent_req, timeout=20).read().decode("utf-8")
                    )
                    entries = json.loads(ent_raw).get("entries", [])
                    if not entries:
                        break
                    batch_certs += len(entries)
                    cur_start += len(entries)

                    for entry in entries:
                        domains = extract_domains_from_ct_entry(entry)
                        for d in domains:
                            if filter_domain(d):
                                enqueue_domain_stages(db_conn, d)
                                queued += 1

                CERT_COUNTER += batch_certs
                if queued:
                    print(f"[+] CT Log queued {queued} tasks from {batch_certs} certs ({base_url})", flush=True)
        except Exception as e:
            print(f"[!] CT Log poll warning ({base_url}): {e}", flush=True)
        await asyncio.sleep(6)

# --- 3. PAAS WILDCARD SUBDOMAIN HUNTER (pages.dev / vercel.app / workers.dev) ---
PAAS_SUFFIXES = (".pages.dev", ".vercel.app", ".workers.dev")
PAAS_PREFIXES = [
    "verify-human", "cloudflare-verify", "human-check", "captcha-verify",
    "cf-check", "security-verify", "robot-check", "browser-update",
    "claude-verify", "invoice-view", "doc-verify", "meet-verify", "zoom-check",
]

def _probe_single_paas_host(host: str) -> bool:
    """Lightweight HTTP check to see if a PaaS subdomain exists and returns an active page."""
    try:
        req = urllib.request.Request(
            f"https://{host}",
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0",
                "Referer": "https://www.google.com/",
            },
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            if resp.status == 200:
                body = resp.read(2048).decode("utf-8", errors="ignore").lower()
                # Skip default Cloudflare/Vercel 404 or blank template pages
                if any(k in body for k in ["verify", "captcha", "human", "robot", "clipboard", "windows", "turnstile", "check"]):
                    return True
    except Exception:
        pass
    return False

async def paas_wildcard_prober(db_conn):
    """Probes common ClickFix PaaS subdomain permutations hidden behind wildcard SSL certs."""
    global PAAS_PROBED_COUNTER
    loop = asyncio.get_running_loop()
    chars = string.ascii_lowercase + string.digits

    while True:
        candidates = []
        for _ in range(15):
            prefix = random.choice(PAAS_PREFIXES)
            suffix = random.choice(PAAS_SUFFIXES)
            # Test both bare prefix-number and random 3-char hash variants
            tag = random.choice([
                str(random.randint(1, 99)),
                "".join(random.choices(chars, k=3)),
                "app", "pro", "live", "web", "v1", "v2",
            ])
            candidates.append(f"{prefix}-{tag}{suffix}")

        for host in candidates:
            PAAS_PROBED_COUNTER += 1
            is_live = await loop.run_in_executor(None, _probe_single_paas_host, host)
            if is_live:
                print(f"[+] Live PaaS Lure Candidate Found: {host}", flush=True)
                enqueue_domain_stages(db_conn, host, immediate_only=True)

        await asyncio.sleep(8)

async def main():
    print("[1/4] Initializing SQLite queue at:", DB_PATH, flush=True)
    db_conn = init_db()
    db_conn.execute("UPDATE scan_tasks SET status = 'pending' WHERE status = 'running'")
    db_conn.commit()

    loop = asyncio.get_running_loop()
    print("[2/4] Starting Playwright engine...", flush=True)
    async with async_playwright() as p:
        print("[3/4] Launching headless Chromium...", flush=True)
        browser = await p.chromium.launch(
            headless=True,
            timeout=20000,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--disable-gpu",
            ],
        )
        print("[4/4] ClickFix Hunter v3 Active! Hits will save to:", HITS_PATH, flush=True)

        scheduler_task = asyncio.create_task(scheduler_loop(browser, db_conn))
        ct_poller_task = asyncio.create_task(direct_ct_log_poller(db_conn))
        paas_task = asyncio.create_task(paas_wildcard_prober(db_conn))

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

        await asyncio.gather(scheduler_task, ct_poller_task, paas_task)

if __name__ == "__main__":
    print("[0/4] Booting hunter.py (v3 Stealth + PaaS + EtherHiding)...", flush=True)
    asyncio.run(main())
