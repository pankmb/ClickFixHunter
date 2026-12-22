import asyncio
import base64
import json
import os
import re
import sqlite3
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

MAX_CONCURRENT_WORKERS = 3
MAX_PENDING_QUEUE_SIZE = 5000
SCAN_DELAYS_SECONDS = [0, 900, 3600]

CERT_COUNTER = 0
DEBUG_SAMPLE_PRINTED = False

LURE_KEYWORDS = re.compile(
    r"(verify|captcha|cloudflare|human|check|robot|meet|zoom|teams|webex|fix|update|"
    r"auth|browser|session|support|booking|invoice|doc|pdf|drive|wallet|connect|patch|driver)",
    re.IGNORECASE,
)

HIGH_SIGNAL_KEYWORDS = re.compile(
    r"(verify|captcha|cloudflare|human|robot|meet|zoom|fix|browser|auth|check)",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = (
    ".top", ".xyz", ".click", ".icu", ".vip", ".sbs", ".shop",
    ".online", ".site", ".cfd", ".buzz", ".live", ".tech", ".store", ".pro"
)

MAINSTREAM_TLDS = (".com", ".net", ".org", ".io", ".co", ".app", ".dev", ".us", ".uk", ".in")

DOM_INDICATORS = [
    "windows + r", "win + r", "windows key + r", "win key + r", "⊞ + r", "⊞+r", "run dialog",
    "file explorer", "windows + e", "win + e", "ctrl + l", "alt + d", "address bar",
    "windows + x", "win + x", "open powershell", "open terminal", "command prompt",
    "ctrl + v", "ctrl+v", "paste the", "press enter", "hit enter",
    "ctrl + shift + i", "ctrl + shift + j", "f12", "allow pasting", "developer tools",
    "command + space", "cmd + space", "⌘ + space", "command + v", "cmd + v", "press return",
    "ctrl + alt + t", "ctrl + shift + v",
    "navigator.clipboard.writetext", "navigator.clipboard.write", "clipboarditem",
    "execcommand('copy')", 'execcommand("copy")',
]

PAYLOAD_INDICATORS = [
    "mshta", "powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "conhost",
    "rundll32", "regsvr32", "wscript", "cscript", "bitsadmin", "certutil",
    "msiexec", "forfiles", "pcalua", "curl ", "wget ", "irm ", "iex(", "iex ",
    "invoke-expression", "invoke-webrequest", "-enc ", "-encodedcommand",
    "\\", "webdav", "@ssl", "osascript", "/bin/bash", "/bin/sh", "zsh -c",
    "bash -c", "base64 -d", "xattr -c", "chmod +x", "document.cookie", "localstorage",
]

OS_PROFILES = [
    {
        "name": "Windows_11_Chrome",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "Win32",
    },
    {
        "name": "macOS_Safari",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
        "platform": "MacIntel",
    },
]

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

def enqueue_domain_stages(db_conn, domain: str):
    now = time.time()
    try:
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending'")
        if cur.fetchone()[0] >= MAX_PENDING_QUEUE_SIZE:
            return
        for idx, delay in enumerate(SCAN_DELAYS_SECONDS):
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

def filter_domain(domain: str) -> bool:
    domain = domain.lower().lstrip("*.")
    if len(domain) > 65 or domain.count(".") > 3:
        return False

    if any(ignore in domain for ignore in [
        "amazonaws.com", "aws.dev", "azurewebsites.net", "cloudfront.net", "akamaized.net",
        "fastly.net", "googleusercontent.com", "gstatic.com", "microsoft.com",
        "google.com", "apple.com", "cloudflare.com", "github.io", "gitlab.io",
        "pki.goog", "letsencrypt.org", "digicert.com", "sectigo.com", "globalsign.com",
        "amazontrust.com"
    ]):
        return False

    if domain.endswith(SUSPICIOUS_TLDS) and LURE_KEYWORDS.search(domain):
        return True

    if domain.endswith(MAINSTREAM_TLDS) and HIGH_SIGNAL_KEYWORDS.search(domain):
        return True

    if any(k in domain for k in [
        "verify-human", "cloudflare-check", "captcha-verify", "browser-fix",
        "human-check", "security-verify", "robot-check", "meet-join", "zoom-update",
        "verify-account", "captcha-check", "human-verify"
    ]):
        return True

    return False

async def scan_with_profile(browser, domain: str, profile: dict) -> dict | None:
    url = f"https://{domain}"
    context = await browser.new_context(
        user_agent=profile["user_agent"],
        viewport={"width": 1280, "height": 720},
        locale="en-US",
        timezone_id="America/New_York",
        permissions=["clipboard-read", "clipboard-write"],
    )

    await context.route(
        "**/*",
        lambda route: route.abort()
        if route.request.resource_type in {"image", "media", "font"}
        else route.continue_(),
    )

    page = await context.new_page()

    init_js = (
        f"Object.defineProperty(navigator, 'platform', {{ get: () => '{profile['platform']}' }});\n"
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
        response = await page.goto(url, timeout=10000, wait_until="domcontentloaded")
        if not response or response.status >= 400:
            return None

        await page.wait_for_timeout(2000)

        for selector in [
            "text=/verify/i", "text=/human/i", "text=/robot/i",
            "text=/continue/i", "text=/fix/i", "text=/copy/i",
            "input[type='checkbox']", "button", "[role='button']"
        ]:
            try:
                el = page.locator(selector).first
                if await el.is_visible(timeout=300):
                    await el.click(timeout=600)
                    await page.wait_for_timeout(600)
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

        if (matched_dom and matched_payload) or len(matched_dom) >= 2 or captured_js_clipboard:
            ioc_analysis = analyze_payloads(all_strings)
            return {
                "os_profile": profile["name"],
                "final_url": page.url,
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
            print(f"\n[!] CLICKFIX HIT ({alert['scan_stage']} | {profile['name']}): {domain}", flush=True)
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
            print(f"[.] Alive | Certs seen: {CERT_COUNTER} | Pending scans: {pending}", flush=True)
        await asyncio.sleep(10)

def certstream_callback(message, context, db_conn):
    global CERT_COUNTER
    if message["message_type"] == "certificate_update":
        CERT_COUNTER += 1
        all_domains = message["data"]["leaf_cert"]["all_domains"]
        for domain in all_domains:
            if filter_domain(domain):
                clean_domain = domain.lower().lstrip("*.")
                enqueue_domain_stages(db_conn, clean_domain)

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
    """Properly parses RFC 6962 MerkleTreeLeaf (X.509 and Precertificate) using cryptography.x509."""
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

async def direct_ct_log_poller(db_conn):
    """Paginates through the newest 1,000 certs on Let's Encrypt Oak & Cloudflare Nimbus CT logs."""
    global CERT_COUNTER, DEBUG_SAMPLE_PRINTED
    ct_logs = [
        "https://oak.ct.letsencrypt.org/2026h2/ct/v1",
        "https://ct.cloudflare.com/logs/nimbus2026/ct/v1",
        "https://ct.googleapis.com/logs/us1/argon2026h2/ct/v1",
    ]
    log_idx = 0
    loop = asyncio.get_running_loop()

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
                sample_domains = []

                # Paginate in chunks because CT servers cap each response (e.g. 32-256 entries)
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
                        if len(sample_domains) < 6 and domains:
                            for cand in domains:
                                if not cand.endswith(".aws.dev"):
                                    sample_domains.append(cand)
                                    break
                        for d in domains:
                            if filter_domain(d):
                                enqueue_domain_stages(db_conn, d)
                                queued += 1

                CERT_COUNTER += batch_certs
                if not DEBUG_SAMPLE_PRINTED and sample_domains:
                    print(f"[i] Sample real SAN domains: {sample_domains[:6]}", flush=True)
                    DEBUG_SAMPLE_PRINTED = True
                if queued:
                    print(f"[+] Direct CT Log queued {queued} tasks from {batch_certs} certs ({base_url})", flush=True)
        except Exception as e:
            print(f"[!] Direct CT Log poll warning ({base_url}): {e}", flush=True)
        await asyncio.sleep(6)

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
        print("[4/4] ClickFix Hunter Active! Hits will save to:", HITS_PATH, flush=True)

        scheduler_task = asyncio.create_task(scheduler_loop(browser, db_conn))
        ct_poller_task = asyncio.create_task(direct_ct_log_poller(db_conn))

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

        await asyncio.gather(scheduler_task, ct_poller_task)

if __name__ == "__main__":
    print("[0/4] Booting hunter.py...", flush=True)
    asyncio.run(main())
