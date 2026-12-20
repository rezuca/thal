#!/usr/bin/env python3
"""
Thal — Zero-Cloud Android Share-Sheet Brain (v0.3.1 · KeryDB-native)
--------------------------------------------------------------------
Named after the thalamus, the brain's sensory relay hub.
Turns Android's Share Sheet, clipboard, and screenshots into a
zero-cloud, encrypted personal action bus powered by KeryDB:

  • 0-token deterministic router (links, finance, tasks, code, OTPs, notes)
  • Tracking-parameter stripper & domain auto-tagger
  • Clipboard capture (`thal clip`) & screenshot OCR (`tesseract` / local vision LLM)
  • Programmable share rules (`~/.thal/rules.json`) with Termux:API actions
  • KeryDB SQL expense ledger (`thal spend`) with 0-token merchant/category parsing
  • Natural-time task reminders (`thal due`, `thal done`) & daily brief (`thal digest`)
  • Zero-CDN mobile-first offline HTML viewer (`thal ui --export` / `--serve`)

Zero external dependencies beyond kerydb.py + Python 3 standard library.
Built for Termux on Android, Linux, macOS, and Windows.
"""

from __future__ import annotations

import argparse
import base64
import html
import http.server
import json
import mimetypes
import os
import re
import shlex
import shutil
import socketserver
import stat
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _import_kerydb():
    """Import KeryDB from PYTHONPATH, alongside thal.py, or ~/kerykon."""
    candidates = [
        Path(__file__).resolve().parent,
        Path.home() / "kerykon",
        Path.home() / "kerykon" / "kerykon",
    ]
    for p in candidates:
        s = str(p)
        if p.is_dir() and s not in sys.path:
            sys.path.insert(0, s)
    try:
        from kerydb import KeryDB, KeryDBError, KeryDBSecurityError
        return KeryDB, KeryDBError, KeryDBSecurityError
    except ImportError as exc:
        raise SystemExit(
            "Could not import kerydb.py. Place kerydb.py next to thal.py, "
            "in ~/kerykon, or add its folder to PYTHONPATH."
        ) from exc


KeryDB, KeryDBError, KeryDBSecurityError = _import_kerydb()


VERSION = "0.3.1"
DEFAULT_HOME = Path(os.environ.get("THAL_HOME", Path.home() / ".thal"))
DEFAULT_DB = Path(os.environ.get("THAL_DB", DEFAULT_HOME / "thal.kdb"))
DEFAULT_NS = os.environ.get("THAL_NS", "thal")
CONFIG_PATH = DEFAULT_HOME / "config.json"
RULES_PATH = DEFAULT_HOME / "rules.json"
OTP_DEFAULT_TTL_SECONDS = 600.0  # Auto-expire captured OTPs after 10 minutes

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"}

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "fbclid", "gclid", "igshid", "igsh", "si", "ref", "ref_src",
    "s", "t", "feature", "spm", "mc_cid", "mc_eid",
}

DOMAIN_TAGS: dict[str, tuple[str, ...]] = {
    "github.com": ("code", "repo"),
    "gitlab.com": ("code", "repo"),
    "huggingface.co": ("ai", "model"),
    "youtube.com": ("video", "watch"),
    "youtu.be": ("video", "watch"),
    "instagram.com": ("social",),
    "x.com": ("social",),
    "twitter.com": ("social",),
    "reddit.com": ("forum", "read"),
    "arxiv.org": ("paper", "ai"),
    "amazon.in": ("shop",),
    "amazon.com": ("shop",),
    "flipkart.com": ("shop",),
}

AMOUNT_RE = re.compile(
    r"(?P<cur>₹|Rs\.?|INR|\$|USD|EUR|€|£|GBP)\s*(?P<num>[\d,]+(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s-]?)?(?:\d{10}|\d{5}[\s-]\d{5})(?!\w)")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
OTP_RE = re.compile(r"\b(?:otp|verification code|one[- ]time password|passcode|code is)\b", re.IGNORECASE)
OTP_NEAR_RE = re.compile(
    r"(?:otp|code|passcode|pin)\s*(?:is|:|-|–)?\s*(\d{4,8})\b|\b(\d{4,8})\s*(?:is your|is the)\s*(?:otp|code|verification)",
    re.IGNORECASE,
)
OTP_ANY_RE = re.compile(r"\b(\d{4,8})\b")
MONEY_WORD_RE = re.compile(
    r"\b(?:debited|credited|upi|paid|payment|invoice|receipt|txn|transaction|sent to|received from|spent|order total)\b",
    re.IGNORECASE,
)
CREDIT_WORD_RE = re.compile(r"\b(?:credited|received|refund|cashback|salary|deposited)\b", re.IGNORECASE)
MERCHANT_RE = re.compile(
    r"(?:paid to|sent to|received from|at|to|from|merchant[:\s]+)\s+([A-Za-z0-9][A-Za-z0-9 &._'-]{1,36}?)(?=\s+(?:on|via|txn|ref|upi|for|using|dated|rs\.?|inr|₹|\$|\d{4,})|[.,;\n]|$)",
    re.IGNORECASE,
)
TASK_RE = re.compile(
    r"\b(?:remind me|todo|to-do|don't forget|buy|call|reply to|send to|tomorrow|tonight|next week|deadline|in \d+\s*(?:m|min|mins|minutes|h|hr|hrs|hours))\b",
    re.IGNORECASE,
)
TIME_HINT_RE = re.compile(
    r"\b(?:today|tonight|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|in \d+\s*(?:m|min|mins|minutes|h|hr|hrs|hours)|\d{1,2}(?::\d{2})?\s*(?:am|pm)|\d{1,2}:\d{2})\b",
    re.IGNORECASE,
)
CODE_HINT_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|^\s*(?:def |class |import |from |function |const |let |var |curl |git |python3? |npm |pip )|```|\{\s*\"[^\"]+\"\s*:)",
    re.MULTILINE,
)

EXPENSE_CATEGORIES: dict[str, tuple[str, ...]] = {
    "food": ("chai", "tea", "coffee", "cafe", "swiggy", "zomato", "restaurant", "bakery", "pizza", "burger", "food", "biryani", "snack", "grocery", "blinkit", "zepto"),
    "shopping": ("amazon", "flipkart", "myntra", "meesho", "shopify", "store", "mart", "mall", "clothes", "shoes"),
    "transport": ("uber", "ola", "rapido", "metro", "irctc", "train", "bus", "petrol", "fuel", "auto", "cab", "flight"),
    "bills": ("jio", "airtel", "vi ", "recharge", "electricity", "broadband", "wifi", "rent", "water", "gas", "bill", "emi"),
    "ai_dev": ("openai", "groq", "anthropic", "github", "vercel", "cloudflare", "domain", "server", "hosting", "colab"),
}

WEEKDAYS = {
    "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
    "friday": 4, "saturday": 5, "sunday": 6,
}

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "auto-copy-otp",
        "match": {"kind": "otp"},
        "actions": {"copy_otp": True, "vibrate": 60},
    },
    {
        "name": "finance-buzz",
        "match": {"kind": "finance"},
        "actions": {"vibrate": 90, "log_expense": True},
    },
    {
        "name": "youtube-watch-later",
        "match": {"domain": "youtube.com"},
        "actions": {"add_tags": ["watch-later"]},
    },
]


# ---------------------------------------------------------------------------
# Deterministic 0-token router, OTP extractor, finance parser & time parser
# ---------------------------------------------------------------------------

@dataclass
class RoutedItem:
    kind: str
    title: str
    body: str
    clean_url: str | None
    domain: str
    tags: list[str]
    entities: dict[str, Any]
    source: str
    routed_by: str
    ttl: float | None = None
    due_at: str | None = None
    expense: dict[str, Any] | None = None


def _strip_url_trailing_punct(raw_url: str) -> str:
    """Trim sentence-ending punctuation without breaking balanced parens in Wikipedia URLs."""
    u = raw_url.strip()
    while u and u[-1] in ".,;:!?'\"}>]":
        u = u[:-1]
    while u.endswith(")") and u.count(")") > u.count("("):
        u = u[:-1]
    return u


def clean_url(raw_url: str) -> tuple[str, str]:
    trimmed = _strip_url_trailing_punct(raw_url)
    parsed = urllib.parse.urlsplit(trimmed)
    host = parsed.netloc.lower().removeprefix("www.")
    q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    kept = [(k, v) for k, v in q if k.lower() not in TRACKING_PARAMS]
    rebuilt = urllib.parse.urlunsplit((
        parsed.scheme.lower() or "https",
        parsed.netloc,
        parsed.path,
        urllib.parse.urlencode(kept, doseq=True),
        parsed.fragment,
    ))
    return rebuilt, host


def _derive_url_title(cleaned: str, host: str) -> str:
    parsed = urllib.parse.urlsplit(cleaned)
    parts = [p for p in parsed.path.split("/") if p]
    if parts:
        slug = urllib.parse.unquote(parts[-1]).replace("-", " ").replace("_", " ")
        slug = slug[:64].strip()
        if slug:
            return f"{host}: {slug}"
    return host or cleaned[:64]


def _first_line_title(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:72]
    return "(empty)"


def extract_otp_code(text: str) -> str | None:
    """Extract the actual OTP code, avoiding 4-digit years (e.g. 2026) before the code."""
    m = OTP_NEAR_RE.search(text)
    if m:
        return m.group(1) or m.group(2)
    candidates = OTP_ANY_RE.findall(text)
    if not candidates:
        return None
    # Prefer 6-digit codes, then non-year codes
    six = [c for c in candidates if len(c) == 6]
    if six:
        return six[0]
    non_years = [c for c in candidates if not (len(c) == 4 and 1900 <= int(c) <= 2099)]
    return non_years[0] if non_years else candidates[0]


def _normalize_currency(raw: str) -> str:
    r = raw.strip().lower().rstrip(".")
    if r in ("₹", "rs", "inr"):
        return "INR"
    if r in ("$", "usd"):
        return "USD"
    if r in ("€", "eur"):
        return "EUR"
    if r in ("£", "gbp"):
        return "GBP"
    return raw.upper()


def parse_expense(text: str) -> dict[str, Any] | None:
    m = AMOUNT_RE.search(text)
    if not m:
        return None
    raw_num = m.group("num").replace(",", "")
    try:
        amount = float(raw_num)
    except ValueError:
        return None
    if amount <= 0:
        return None
    currency = _normalize_currency(m.group("cur"))
    direction = "credit" if CREDIT_WORD_RE.search(text) else "debit"
    mm = MERCHANT_RE.search(text)
    merchant = mm.group(1).strip(" -–—:.,") if mm else "Unknown"
    if not merchant or merchant.lower() in {"a/c", "account", "upi", "bank"}:
        merchant = "Unknown"
    low = text.lower()
    category = "general"
    for cat, kws in EXPENSE_CATEGORIES.items():
        if any(kw in low for kw in kws):
            category = cat
            break
    return {
        "amount": amount,
        "currency": currency,
        "direction": direction,
        "merchant": merchant,
        "category": category,
    }


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
        return dt
    except ValueError:
        return None


def parse_due_time(text: str, now: datetime | None = None) -> str | None:
    """Resolve simple natural-language reminders into an ISO-8601 local timestamp."""
    now = now or datetime.now().astimezone()
    low = text.lower()

    rel = re.search(r"\bin\s+(\d+)\s*(m|min|mins|minutes|h|hr|hrs|hours)\b", low)
    if rel:
        qty = int(rel.group(1))
        if qty > 0:
            unit = rel.group(2)
            delta = timedelta(minutes=qty) if unit.startswith("m") else timedelta(hours=qty)
            return (now + delta).replace(second=0, microsecond=0).isoformat(timespec="minutes")

    target_date = None
    if "tomorrow" in low:
        target_date = (now + timedelta(days=1)).date()
    elif "today" in low or "tonight" in low:
        target_date = now.date()
    else:
        for wd_name, wd_num in WEEKDAYS.items():
            if re.search(rf"\b{wd_name}\b", low):
                days_ahead = (wd_num - now.weekday()) % 7 or 7
                target_date = (now + timedelta(days=days_ahead)).date()
                break

    tm = re.search(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b", low)
    tm24 = re.search(r"\b([01]?\d|2[0-3]):([0-5]\d)\b", low) if not tm else None

    hour: int | None = None
    minute = 0
    if tm:
        h_raw = int(tm.group(1))
        m_raw = int(tm.group(2) or 0)
        ampm = tm.group(3)
        if 1 <= h_raw <= 12 and 0 <= m_raw <= 59:
            hour = h_raw
            minute = m_raw
            if ampm == "pm" and hour != 12:
                hour += 12
            elif ampm == "am" and hour == 12:
                hour = 0
    elif tm24:
        hour = int(tm24.group(1))
        minute = int(tm24.group(2))
    elif "tonight" in low:
        hour, minute = 20, 0
    elif target_date is not None:
        hour, minute = 9, 0

    if target_date is None and hour is None:
        return None
    if target_date is None:
        target_date = now.date()
        candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate.isoformat(timespec="minutes")

    return now.replace(
        year=target_date.year,
        month=target_date.month,
        day=target_date.day,
        hour=hour if hour is not None else 9,
        minute=minute,
        second=0,
        microsecond=0,
    ).isoformat(timespec="minutes")


def route_payload(raw_text: str, source: str = "share", keep_otp: bool = False) -> RoutedItem:
    text = raw_text.strip()
    tags: set[str] = set()
    entities: dict[str, Any] = {}
    cleaned: str | None = None
    host = ""
    ttl: float | None = None
    due_at: str | None = None
    expense: dict[str, Any] | None = None

    urls = URL_RE.findall(text)
    if urls:
        cleaned, host = clean_url(urls[0])
        entities["urls"] = [cleaned]
        for dom, dom_tags in DOMAIN_TAGS.items():
            if host == dom or host.endswith("." + dom):
                tags.update(dom_tags)
        if not any(t in tags for t in ("video", "code", "social", "shop", "paper", "ai")):
            tags.add("read")

    emails = EMAIL_RE.findall(text)
    if emails:
        entities["emails"] = sorted(set(emails))
        tags.add("contact")

    phones = [p.strip() for p in PHONE_RE.findall(text)]
    if phones:
        entities["phones"] = sorted(set(phones))
        tags.add("contact")

    amounts = [m.group(0).strip() for m in AMOUNT_RE.finditer(text)]
    if amounts:
        entities["amounts"] = amounts

    time_hints = sorted(set(m.strip() for m in TIME_HINT_RE.findall(text)))
    if time_hints:
        entities["time_hints"] = time_hints

    if OTP_RE.search(text):
        kind = "otp"
        tags.update(("security", "ephemeral"))
        code = extract_otp_code(text)
        if code:
            entities["otp_code"] = code
        title = "OTP / verification code"
        if not keep_otp:
            ttl = OTP_DEFAULT_TTL_SECONDS
    elif CODE_HINT_RE.search(text):
        kind = "code"
        tags.add("code")
        if "Traceback" in text:
            tags.add("debug")
        title = _first_line_title(text)
    elif amounts and MONEY_WORD_RE.search(text):
        kind = "finance"
        tags.add("money")
        expense = parse_expense(text)
        if expense:
            tags.add(expense["category"])
            sign = "+" if expense["direction"] == "credit" else "-"
            title = f"{sign}{expense['currency']} {expense['amount']:g} · {expense['merchant']}"[:80]
        else:
            title = f"{amounts[0]} — {_first_line_title(text)}"[:80]
    elif cleaned and len(text.split()) <= 12:
        kind = "link"
        title = _derive_url_title(cleaned, host)
    elif TASK_RE.search(text):
        kind = "task"
        tags.add("action")
        due_at = parse_due_time(text)
        if due_at:
            entities["due_at"] = due_at
        title = _first_line_title(text)
    elif cleaned:
        kind = "link"
        title = _first_line_title(text)
    else:
        kind = "note"
        title = _first_line_title(text)

    if source and source != "share":
        tags.add(source)

    return RoutedItem(
        kind=kind,
        title=title,
        body=text,
        clean_url=cleaned,
        domain=host,
        tags=sorted(tags),
        entities=entities,
        source=source,
        routed_by="0-token-rules",
        ttl=ttl,
        due_at=due_at,
        expense=expense,
    )


# ---------------------------------------------------------------------------
# Screenshot OCR & local LLM / Vision helpers
# ---------------------------------------------------------------------------

def extract_image_text(
    img_path: Path,
    *,
    llm_enabled: bool = False,
    llm_url: str = "http://127.0.0.1:8080",
    llm_model: str = "qwen3.5-2b",
) -> tuple[str, str]:
    """Extract text from a shared screenshot via local tesseract or local vision LLM."""
    if shutil.which("tesseract"):
        try:
            res = subprocess.run(
                ["tesseract", str(img_path), "stdout", "--psm", "6"],
                capture_output=True, text=True, timeout=20, check=True,
            )
            extracted = res.stdout.strip()
            if extracted:
                return extracted, "ocr:tesseract"
        except Exception:
            pass

    if llm_enabled:
        mime = mimetypes.guess_type(str(img_path))[0] or "image/png"
        b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
        payload = {
            "model": llm_model,
            "temperature": 0.1,
            "max_tokens": 400,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Transcribe all readable text from this screenshot cleanly."},
                        {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}},
                    ],
                }
            ],
        }
        req = urllib.request.Request(
            llm_url.rstrip("/") + "/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            txt = data["choices"][0]["message"]["content"].strip()
            if txt:
                return txt, f"vision:{llm_model}"
        except Exception:
            pass

    size_kb = round(img_path.stat().st_size / 1024, 1)
    return (
        f"[Screenshot saved: {img_path.name} ({size_kb} KB) — install tesseract or enable local vision LLM to OCR]",
        "image:meta-only",
    )


def maybe_enrich_with_local_llm(item: RoutedItem, endpoint: str, model: str) -> RoutedItem:
    """Optional escalation to a local llama.cpp / Zeux OpenAI-compatible server."""
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 120,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Classify this shared Android item. Reply ONLY with compact JSON: "
                    '{"title":"<=6 words","tags":["t1","t2"],"kind":"link|task|note|finance|code"}'
                ),
            },
            {"role": "user", "content": item.body[:1200]},
        ],
    }
    req = urllib.request.Request(
        endpoint.rstrip("/") + "/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        content = data["choices"][0]["message"]["content"].strip()
        match = re.search(r"\{.*\}", content, re.DOTALL)
        if not match:
            return item
        parsed = json.loads(match.group(0))
        if isinstance(parsed.get("title"), str) and parsed["title"].strip():
            item.title = parsed["title"].strip()[:80]
        if isinstance(parsed.get("kind"), str) and parsed["kind"] in {
            "link", "task", "note", "finance", "code", "otp"
        }:
            item.kind = parsed["kind"]
        if isinstance(parsed.get("tags"), list):
            extra = [str(t).strip().lower().lstrip("#") for t in parsed["tags"] if str(t).strip()]
            item.tags = sorted(set(item.tags) | set(extra))
        item.routed_by = f"local-llm:{model}"
    except Exception:
        pass
    return item


# ---------------------------------------------------------------------------
# Android / Termux:API helpers & Programmable Rules Engine
# ---------------------------------------------------------------------------

def read_clipboard() -> str:
    for cmd in (
        ["termux-clipboard-get"],
        ["wl-paste", "--no-newline"],
        ["xclip", "-selection", "clipboard", "-o"],
        ["pbpaste"],
    ):
        if shutil.which(cmd[0]):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True)
                return res.stdout
            except Exception:
                continue
    return ""


def write_clipboard(text: str) -> bool:
    for cmd in (
        ["termux-clipboard-set"],
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["pbcopy"],
    ):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, timeout=5, check=True)
                return True
            except Exception:
                continue
    return False


def vibrate_android(ms: int = 80) -> None:
    if shutil.which("termux-vibrate"):
        try:
            subprocess.Popen(
                ["termux-vibrate", "-d", str(max(20, min(ms, 1000)))],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass


def notify_android(
    title: str,
    content: str,
    *,
    notif_id: str | None = None,
    action_label: str | None = None,
    action_cmd: str | None = None,
) -> None:
    """Fire Termux notification (or lightweight toast when no ID/action needed)."""
    if notif_id and shutil.which("termux-notification"):
        cmd = ["termux-notification", "--id", notif_id, "--title", title, "--content", content[:240]]
        if action_label and action_cmd:
            cmd += ["--button1", action_label, "--button1-action", action_cmd]
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except Exception:
            pass
    if shutil.which("termux-toast"):
        try:
            subprocess.Popen(
                ["termux-toast", "-g", "bottom", f"{title}: {content[:70]}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass


def load_rules(rules_path: Path = RULES_PATH) -> list[dict[str, Any]]:
    if rules_path.exists():
        try:
            data = json.loads(rules_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [r for r in data if isinstance(r, dict)]
        except Exception:
            pass
    return list(DEFAULT_RULES)


def apply_rules(item: RoutedItem, rules: list[dict[str, Any]]) -> list[str]:
    """Evaluate declarative share rules against a routed item and return triggered rule names."""
    triggered: list[str] = []
    for rule in rules:
        match = rule.get("match") or {}
        if not isinstance(match, dict):
            continue
        if "kind" in match and item.kind != match["kind"]:
            continue
        if "source" in match and item.source != match["source"]:
            continue
        if "tag" in match and match["tag"] not in item.tags:
            continue
        if "domain" in match:
            dom = str(match["domain"]).lower()
            if not (item.domain == dom or item.domain.endswith("." + dom)):
                continue
        if "contains" in match:
            try:
                if not re.search(str(match["contains"]), item.body, re.IGNORECASE):
                    continue
            except re.error:
                # Never let a malformed user regex break a phone share
                continue

        actions = rule.get("actions") or {}
        if not isinstance(actions, dict):
            continue
        if isinstance(actions.get("add_tags"), list):
            extra = [str(t).strip().lower().lstrip("#") for t in actions["add_tags"] if str(t).strip()]
            item.tags = sorted(set(item.tags) | set(extra))
        if actions.get("set_ttl") is not None:
            try:
                item.ttl = float(actions["set_ttl"])
            except (TypeError, ValueError):
                pass
        if actions.get("copy_otp") and item.entities.get("otp_code"):
            write_clipboard(str(item.entities["otp_code"]))
        if actions.get("vibrate"):
            try:
                vibrate_android(int(actions["vibrate"]))
            except (TypeError, ValueError):
                pass
        if actions.get("notify"):
            notify_android(f"Thal · {rule.get('name', item.kind)}", item.title, notif_id=f"thal-{item.kind}")
        if actions.get("log_expense") and not item.expense:
            item.expense = parse_expense(item.body)

        triggered.append(str(rule.get("name", "unnamed-rule")))
    return triggered


# ---------------------------------------------------------------------------
# Config, KeryDB vault & SQL schema (expenses + tasks)
# ---------------------------------------------------------------------------

def load_config() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    return {}


def resolve_passphrase(cfg: dict[str, Any]) -> str | None:
    env_pw = os.environ.get("THAL_PASSPHRASE") or os.environ.get("KERYDB_PASSPHRASE")
    if env_pw:
        return env_pw
    pw_file = cfg.get("passphrase_file")
    if pw_file:
        p = Path(pw_file).expanduser()
        if p.is_file():
            txt = p.read_text(encoding="utf-8").strip()
            if txt:
                return txt
    return None


def init_sql_tables(db: Any) -> None:
    db.sql(
        """
        CREATE TABLE IF NOT EXISTS expenses (
            doc_id TEXT PRIMARY KEY,
            amount REAL,
            currency TEXT,
            direction TEXT,
            merchant TEXT,
            category TEXT,
            created_at TEXT
        )
        """
    )
    db.sql(
        """
        CREATE TABLE IF NOT EXISTS tasks (
            doc_id TEXT PRIMARY KEY,
            title TEXT,
            due_at TEXT,
            status TEXT,
            created_at TEXT
        )
        """
    )


def open_vault(db_path: Path, passphrase: str | None) -> Any:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = KeryDB(
        str(db_path),
        passphrase=passphrase,
        cipher="auto",
        multi_process=True,
    )
    init_sql_tables(db)
    return db


def save_item(db: Any, namespace: str, item: RoutedItem, triggered_rules: list[str]) -> str:
    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    meta = {
        "kind": item.kind,
        "clean_url": item.clean_url,
        "domain": item.domain,
        "entities": item.entities,
        "source": item.source,
        "routed_by": item.routed_by,
        "due_at": item.due_at,
        "expense": item.expense,
        "rules": triggered_rules,
    }
    doc_id = db.put_doc(
        namespace,
        item.body,
        title=item.title,
        tags=item.tags,
        meta=meta,
        ttl=item.ttl,
    )

    if item.expense:
        exp = item.expense
        db.sql(
            "INSERT INTO expenses (doc_id, amount, currency, direction, merchant, category, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (doc_id, exp["amount"], exp["currency"], exp["direction"], exp["merchant"], exp["category"], now_iso),
        )

    if item.kind == "task":
        db.sql(
            "INSERT INTO tasks (doc_id, title, due_at, status, created_at) VALUES (?, ?, ?, ?, ?)",
            (doc_id, item.title, item.due_at or "", "open", now_iso),
        )

    return doc_id


def _format_ts(ts: float | None) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _doc_to_view(doc: dict[str, Any]) -> dict[str, Any]:
    meta = doc.get("meta") or {}
    return {
        "id": doc["id"],
        "ns": doc.get("ns", DEFAULT_NS),
        "kind": meta.get("kind", "note"),
        "title": doc.get("title", ""),
        "body": doc.get("text", ""),
        "clean_url": meta.get("clean_url"),
        "domain": meta.get("domain", ""),
        "tags": doc.get("tags") or [],
        "entities": meta.get("entities") or {},
        "source": meta.get("source", "share"),
        "routed_by": meta.get("routed_by", "0-token-rules"),
        "due_at": meta.get("due_at"),
        "expense": meta.get("expense"),
        "rules": meta.get("rules") or [],
        "created_at": _format_ts(doc.get("created_at")),
        "expires_at": _format_ts(doc.get("exp")) if doc.get("exp") else None,
        "score": doc.get("score"),
    }


# ---------------------------------------------------------------------------
# Expense ledger, task reminders & morning digest (timezone-safe)
# ---------------------------------------------------------------------------

def compute_spend(db: Any, days: int | None = 7) -> dict[str, Any]:
    cutoff_dt = (datetime.now().astimezone() - timedelta(days=days)) if (days is not None and days > 0) else None
    rows = db.sql(
        "SELECT doc_id, amount, currency, direction, merchant, category, created_at "
        "FROM expenses ORDER BY created_at DESC"
    )

    totals: dict[str, dict[str, float]] = {}
    by_cat: dict[str, float] = {}
    entries: list[dict[str, Any]] = []

    for doc_id, amount, currency, direction, merchant, category, created_at in rows:
        if cutoff_dt is not None:
            row_dt = _parse_iso_dt(created_at)
            if row_dt is not None and row_dt < cutoff_dt:
                continue
        totals.setdefault(currency, {"debit": 0.0, "credit": 0.0})
        totals[currency][direction] = round(totals[currency].get(direction, 0.0) + float(amount), 2)
        if direction == "debit":
            by_cat[category] = round(by_cat.get(category, 0.0) + float(amount), 2)
        entries.append({
            "doc_id": doc_id,
            "amount": float(amount),
            "currency": currency,
            "direction": direction,
            "merchant": merchant,
            "category": category,
            "created_at": created_at,
        })

    return {
        "days": days,
        "count": len(entries),
        "totals": totals,
        "by_category": dict(sorted(by_cat.items(), key=lambda kv: -kv[1])),
        "recent": entries[:20],
    }


def list_tasks(db: Any, status: str = "open") -> list[dict[str, Any]]:
    if status == "all":
        rows = db.sql("SELECT doc_id, title, due_at, status, created_at FROM tasks ORDER BY created_at DESC")
    else:
        rows = db.sql(
            "SELECT doc_id, title, due_at, status, created_at FROM tasks WHERE status = ? ORDER BY created_at DESC",
            (status,),
        )
    now_dt = datetime.now().astimezone()
    out = []
    for doc_id, title, due_at, st, created_at in rows:
        due_dt = _parse_iso_dt(due_at)
        overdue = bool(due_dt is not None and st == "open" and due_dt <= now_dt)
        out.append({
            "doc_id": doc_id,
            "title": title,
            "due_at": due_at or None,
            "status": st,
            "overdue": overdue,
            "created_at": created_at,
        })
    return out


def build_digest(db: Any, namespace: str, days: int = 1) -> dict[str, Any]:
    cutoff_ts = (datetime.now(timezone.utc) - timedelta(days=days)).timestamp()
    all_docs = db.list_docs(namespace, limit=100_000)
    recent_docs = [d for d in all_docs if (d.get("created_at") or 0) >= cutoff_ts]
    spend = compute_spend(db, days=days)
    open_tasks = list_tasks(db, status="open")
    due_tasks = [t for t in open_tasks if t["overdue"] or t["due_at"]]
    return {
        "window_days": days,
        "captured_count": len(recent_docs),
        "open_tasks_count": len(open_tasks),
        "due_tasks": due_tasks[:8],
        "spend": spend,
        "recent_items": [_doc_to_view(d) for d in recent_docs[:8]],
    }


# ---------------------------------------------------------------------------
# Offline Zero-CDN Mobile-First HTML Viewer (`thal ui`)
# ---------------------------------------------------------------------------

def render_offline_ui(items: list[dict[str, Any]], spend: dict[str, Any], tasks: list[dict[str, Any]]) -> str:
    payload = json.dumps({"items": items, "spend": spend, "tasks": tasks}, ensure_ascii=False)
    safe_payload = payload.replace("</", "<\\/")
    generated_at = html.escape(datetime.now().astimezone().strftime("%b %d, %Y · %I:%M %p"))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#000000">
<title>Thal · Vault</title>
<style>
  :root {{
    --bg: #000000;
    --card: #1c1c1c;
    --card-2: #141414;
    --line: rgba(255,255,255,0.09);
    --text: #f3f3f3;
    --muted: #8e8e93;
    --accent: #ffffff;
    --sat: env(safe-area-inset-top, 0px);
    --sab: env(safe-area-inset-bottom, 0px);
  }}
  * {{
    box-sizing: border-box;
    -webkit-tap-highlight-color: transparent;
  }}
  html, body {{
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    user-select: none;
  }}
  ::-webkit-scrollbar {{ display: none; }}
  * {{ scrollbar-width: none; }}
  .wrap {{
    max-width: 680px;
    margin: 0 auto;
    padding: calc(16px + var(--sat)) 16px calc(32px + var(--sab));
  }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 14px;
  }}
  h1 {{
    margin: 0;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.02em;
  }}
  .meta {{
    font-size: 12px;
    color: var(--muted);
  }}
  .search-wrap {{
    position: sticky;
    top: 0;
    z-index: 10;
    padding: 8px 0 10px;
    background: linear-gradient(180deg, #000 72%, rgba(0,0,0,0));
  }}
  input#q {{
    width: 100%;
    height: 44px;
    padding: 0 16px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: var(--card);
    color: var(--text);
    font-size: 16px;
    outline: none;
    user-select: text;
  }}
  input#q:focus {{ border-color: rgba(255,255,255,0.32); }}
  .filters {{
    display: flex;
    flex-wrap: nowrap;
    gap: 8px;
    overflow-x: auto;
    padding: 10px 0 2px;
  }}
  .pill {{
    flex: 0 0 auto;
    height: 32px;
    padding: 0 13px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: transparent;
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background .18s ease, color .18s ease, border-color .18s ease;
  }}
  .pill.active {{
    background: var(--accent);
    color: #000;
    border-color: var(--accent);
  }}
  .summary {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
    margin: 6px 0 14px;
  }}
  .stat {{
    background: var(--card-2);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 10px 12px;
    min-width: 0;
  }}
  .stat .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .stat .v {{ font-size: 15px; font-weight: 600; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .list {{ display: flex; flex-direction: column; gap: 10px; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 14px;
  }}
  .card-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
  }}
  .kind {{
    font-size: 11px;
    font-weight: 600;
    letter-spacing: .06em;
    text-transform: uppercase;
    color: var(--muted);
  }}
  .copy-btn {{
    border: 1px solid var(--line);
    background: transparent;
    color: var(--text);
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    cursor: pointer;
  }}
  .title {{
    font-size: 15.5px;
    font-weight: 600;
    line-height: 1.35;
    margin-bottom: 6px;
    user-select: text;
  }}
  .body {{
    font-size: 14px;
    line-height: 1.45;
    color: #d1d1d6;
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
  }}
  .url {{
    display: inline-block;
    margin-top: 8px;
    font-size: 13px;
    color: #fff;
    text-decoration: underline;
    text-underline-offset: 3px;
    word-break: break-all;
    user-select: text;
  }}
  .tags {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 10px;
  }}
  .tag {{
    font-size: 11.5px;
    color: var(--muted);
    background: rgba(255,255,255,0.05);
    padding: 3px 8px;
    border-radius: 999px;
  }}
  .empty {{
    text-align: center;
    color: var(--muted);
    padding: 40px 0;
    font-size: 14px;
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Thal</h1>
    <div class="meta">Offline · {generated_at}</div>
  </header>
  <div class="summary" id="summary"></div>
  <div class="search-wrap">
    <input id="q" type="search" placeholder="Search vault..." autocomplete="off">
    <div class="filters" id="filters"></div>
  </div>
  <div class="list" id="list"></div>
</div>
<script>
const DATA = {safe_payload};
const kinds = ["all", "link", "task", "finance", "code", "note", "otp"];
let activeKind = "all";

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
}}

async function copyText(txt) {{
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    try {{ await navigator.clipboard.writeText(txt); return true; }} catch {{}}
  }}
  const ta = document.createElement("textarea");
  ta.value = txt;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {{ ok = document.execCommand("copy"); }} catch {{}}
  document.body.removeChild(ta);
  return ok;
}}

function renderSummary() {{
  const totals = DATA.spend.totals || {{}};
  const parts = Object.entries(totals).map(([cur, v]) => `${{cur}} ${{v.debit || 0}}`);
  const spent = parts.length ? parts.join(" · ") : "0";
  const openTasks = (DATA.tasks || []).filter(t => t.status === "open").length;
  document.getElementById("summary").innerHTML = `
    <div class="stat"><div class="k">Saved</div><div class="v">${{DATA.items.length}}</div></div>
    <div class="stat"><div class="k">Open Tasks</div><div class="v">${{openTasks}}</div></div>
    <div class="stat"><div class="k">7d Spend</div><div class="v" title="${{esc(spent)}}">${{esc(spent)}}</div></div>
  `;
}}

function renderFilters() {{
  document.getElementById("filters").innerHTML = kinds.map(k =>
    `<button class="pill ${{k === activeKind ? "active" : ""}}" data-k="${{k}}">${{k}}</button>`
  ).join("");
  document.querySelectorAll(".pill").forEach(btn => {{
    btn.onclick = () => {{ activeKind = btn.dataset.k; renderFilters(); renderList(); }};
  }});
}}

function renderList() {{
  const q = document.getElementById("q").value.trim().toLowerCase();
  const filtered = DATA.items.filter(it => {{
    if (activeKind !== "all" && it.kind !== activeKind) return false;
    if (!q) return true;
    const hay = [it.title, it.body, (it.tags || []).join(" "), it.clean_url || ""].join(" ").toLowerCase();
    return hay.includes(q);
  }});
  const el = document.getElementById("list");
  if (!filtered.length) {{
    el.innerHTML = `<div class="empty">No matching items.</div>`;
    return;
  }}
  el.innerHTML = filtered.map((it, idx) => `
    <article class="card">
      <div class="card-top">
        <span class="kind">${{esc(it.kind)}}${{it.due_at ? " · due " + esc(it.due_at.slice(0,16).replace("T"," ")) : ""}}</span>
        <button class="copy-btn" data-idx="${{idx}}">Copy</button>
      </div>
      <div class="title">${{esc(it.title)}}</div>
      ${{it.body && it.body !== it.title ? `<div class="body">${{esc(it.body)}}</div>` : ""}}
      ${{it.clean_url ? `<a class="url" href="${{esc(it.clean_url)}}" target="_blank" rel="noopener">${{esc(it.clean_url)}}</a>` : ""}}
      <div class="tags">${{(it.tags || []).map(t => `<span class="tag">#${{esc(t)}}</span>`).join("")}}</div>
    </article>
  `).join("");
  el.querySelectorAll(".copy-btn").forEach(btn => {{
    btn.onclick = async () => {{
      const it = filtered[Number(btn.dataset.idx)];
      const txt = it.clean_url || it.body || it.title;
      const ok = await copyText(txt);
      btn.textContent = ok ? "Copied" : "Select";
      setTimeout(() => btn.textContent = "Copy", 1200);
    }};
  }});
}}

document.getElementById("q").addEventListener("input", renderList);
renderSummary();
renderFilters();
renderList();
</script>
</body>
</html>
"""


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# Termux Android Share-Sheet hook installer
# ---------------------------------------------------------------------------

def install_termux_hooks(script_path: Path) -> list[Path]:
    bin_dir = Path.home() / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    abs_script = shlex.quote(str(script_path.resolve()))

    url_opener = bin_dir / "termux-url-opener"
    url_opener.write_text(
        f'#!/data/data/com.termux/files/usr/bin/sh\n'
        f'python3 {abs_script} share --source url-opener "$*"\n',
        encoding="utf-8",
    )
    url_opener.chmod(url_opener.stat().st_mode | stat.S_IEXEC)
    written.append(url_opener)

    file_editor = bin_dir / "termux-file-editor"
    file_editor.write_text(
        f'#!/data/data/com.termux/files/usr/bin/sh\n'
        f'python3 {abs_script} share --source file-editor --file "$1"\n',
        encoding="utf-8",
    )
    file_editor.chmod(file_editor.stat().st_mode | stat.S_IEXEC)
    written.append(file_editor)

    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="thal",
        description="Thal — Zero-Cloud Android Share-Sheet Brain (KeryDB-native)",
    )
    p.add_argument("--db", type=Path, default=None, help="Path to KeryDB vault (.kdb)")
    p.add_argument("--ns", default=None, help="KeryDB namespace (default: thal)")
    p.add_argument("--rules", type=Path, default=RULES_PATH, help="Path to rules.json")
    p.add_argument("--version", action="version", version=f"thal {VERSION} (KeryDB)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("share", help="Route & store a shared string, URL, text file, or screenshot")
    sp.add_argument("text", nargs="*", help="Shared text/URL (or pipe via stdin)")
    sp.add_argument("--file", type=Path, help="Read payload from a shared text or image file")
    sp.add_argument("--source", default="share", help="Origin tag (e.g. url-opener, sms, screenshot)")
    sp.add_argument("--ttl", type=float, help="Optional auto-expiry in seconds")
    sp.add_argument("--keep-otp", action="store_true", help="Do not auto-expire OTP items")
    sp.add_argument("--llm", action="store_true", help="Enrich using local llama.cpp/Zeux server")
    sp.add_argument("--llm-url", default="http://127.0.0.1:8080", help="Local LLM base URL")
    sp.add_argument("--llm-model", default="zeux-1.7b", help="Local LLM model name")
    sp.add_argument("--json", action="store_true", help="Output JSON instead of compact summary")

    sc = sub.add_parser("clip", help="Capture and route current clipboard contents")
    sc.add_argument("--text", help="Override clipboard content (useful for scripts/tests)")
    sc.add_argument("--llm", action="store_true")
    sc.add_argument("--json", action="store_true")

    sf = sub.add_parser("find", help="Ranked full-text search across stored shares")
    sf.add_argument("query", nargs="+", help="Search keywords")
    sf.add_argument("--kind", help="Filter by kind (link, task, note, finance, code, otp)")
    sf.add_argument("--tag", action="append", help="Filter by tag (repeatable)")
    sf.add_argument("--limit", type=int, default=15)
    sf.add_argument("--json", action="store_true")

    sl = sub.add_parser("list", help="List recent captured items")
    sl.add_argument("--kind", help="Filter by kind (link, task, note, finance, code, otp)")
    sl.add_argument("--tag", help="Filter by tag")
    sl.add_argument("--limit", type=int, default=15)
    sl.add_argument("--json", action="store_true")

    sg = sub.add_parser("get", help="Fetch full body of a stored item by ID")
    sg.add_argument("doc_id", help="KeryDB document ID")
    sg.add_argument("--json", action="store_true")

    sd = sub.add_parser("delete", help="Delete an item by ID")
    sd.add_argument("doc_id", help="KeryDB document ID")

    ssp = sub.add_parser("spend", help="Zero-token expense ledger summary from KeryDB SQL")
    ssp.add_argument("--days", type=int, default=7, help="Lookback window in days (0 = all time)")
    ssp.add_argument("--json", action="store_true")

    sdu = sub.add_parser("due", help="List open tasks and optionally trigger Android reminders")
    sdu.add_argument("--all", action="store_true", help="Include completed tasks")
    sdu.add_argument("--notify", action="store_true", help="Push Termux notifications for due tasks")
    sdu.add_argument("--json", action="store_true")

    sdo = sub.add_parser("done", help="Mark a task completed")
    sdo.add_argument("doc_id", help="Task KeryDB document ID")

    sdi = sub.add_parser("digest", help="Zero-token morning/daily summary brief")
    sdi.add_argument("--days", type=int, default=1, help="Window in days (default: 1)")
    sdi.add_argument("--notify", action="store_true", help="Push brief to Termux notification")
    sdi.add_argument("--json", action="store_true")

    sru = sub.add_parser("rules", help="View or initialize programmable share rules")
    sru.add_argument("action", nargs="?", default="show", choices=["show", "init"])

    sui = sub.add_parser("ui", help="Export or serve the offline mobile-first HTML vault viewer")
    sui.add_argument("--export", type=Path, help="Write single-file offline HTML to path")
    sui.add_argument("--serve", action="store_true", help="Serve live locally on 127.0.0.1")
    sui.add_argument("--port", type=int, default=8765, help="Local port for --serve")

    ss = sub.add_parser("stats", help="Show KeryDB vault stats and 0-token ratio")
    ss.add_argument("--json", action="store_true")

    se = sub.add_parser("export", help="Export namespace to portable JSON")
    se.add_argument("--out", type=Path, help="Write JSON to file (stdout if omitted)")

    sb = sub.add_parser("backup", help="Create a standalone hydrated KeryDB backup")
    sb.add_argument("dest", type=Path, help="Destination .kdb path")

    sub.add_parser("verify", help="Verify KeryDB cryptographic & structural integrity")
    sub.add_parser("prune", help="Prune expired items (like old OTPs) from KeryDB")
    sub.add_parser("install", help="Install Termux Android Share-Sheet hooks in ~/bin")
    return p


def _print_compact(item: dict[str, Any]) -> None:
    tags = " ".join(f"#{t}" for t in item["tags"])
    exp = f" · expires {item['expires_at']}" if item.get("expires_at") else ""
    due = f" · due {item['due_at']}" if item.get("due_at") else ""
    score = f" · score {item['score']}" if item.get("score") is not None else ""
    rules = f" · rules={','.join(item['rules'])}" if item.get("rules") else ""
    print(f"[{item['id']}] {item['kind'].upper()} — {item['title']}")
    if item.get("clean_url"):
        print(f"    url: {item['clean_url']}")
    if tags:
        print(f"    tags: {tags}")
    print(f"    via: {item['routed_by']} · {item['created_at']}{due}{exp}{score}{rules}")


def _ingest_text(
    db: Any,
    ns: str,
    raw: str,
    *,
    source: str,
    rules_path: Path,
    cfg: dict[str, Any],
    keep_otp: bool = False,
    ttl_override: float | None = None,
    use_llm: bool = False,
    llm_url: str = "http://127.0.0.1:8080",
    llm_model: str = "zeux-1.7b",
    extra_route_note: str | None = None,
    as_json: bool = False,
) -> int:
    if not raw or not raw.strip():
        print("Nothing to share (empty input).", file=sys.stderr)
        return 2

    item = route_payload(raw, source=source, keep_otp=keep_otp)
    if extra_route_note:
        item.routed_by = f"{extra_route_note}+0-token-rules"
    if ttl_override is not None:
        item.ttl = ttl_override

    if use_llm or cfg.get("llm_enabled"):
        item = maybe_enrich_with_local_llm(
            item,
            cfg.get("llm_url", llm_url),
            cfg.get("llm_model", llm_model),
        )

    triggered = apply_rules(item, load_rules(rules_path))
    doc_id = save_item(db, ns, item, triggered)
    notify_android(f"Thal · {item.kind}", item.title)

    stored = db.get_doc(doc_id)
    out = _doc_to_view(stored) if stored else {"id": doc_id, **asdict(item)}
    if as_json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        _print_compact(out)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config()
    db_path = args.db or Path(cfg["db"]).expanduser() if (args.db or cfg.get("db")) else DEFAULT_DB
    ns = args.ns or cfg.get("ns") or DEFAULT_NS
    passphrase = resolve_passphrase(cfg)

    if args.cmd == "install":
        hooks = install_termux_hooks(Path(__file__))
        print("Installed Termux Share-Sheet hooks:")
        for h in hooks:
            print(f"  - {h}")
        print("\nNow tap Share -> Termux from any Android app.")
        return 0

    if args.cmd == "rules":
        if args.action == "init":
            args.rules.parent.mkdir(parents=True, exist_ok=True)
            args.rules.write_text(json.dumps(DEFAULT_RULES, indent=2), encoding="utf-8")
            print(f"Wrote starter rules to {args.rules}")
        else:
            print(json.dumps(load_rules(args.rules), indent=2))
        return 0

    try:
        db = open_vault(db_path, passphrase)
    except (KeryDBError, KeryDBSecurityError) as exc:
        print(f"KeryDB error: {exc}", file=sys.stderr)
        return 1

    with db:
        if args.cmd == "share":
            route_note = None
            source = args.source
            if args.file:
                if not args.file.is_file():
                    print(f"File not found: {args.file}", file=sys.stderr)
                    return 2
                if args.file.suffix.lower() in IMAGE_EXTS:
                    raw, route_note = extract_image_text(
                        args.file,
                        llm_enabled=bool(args.llm or cfg.get("llm_enabled")),
                        llm_url=cfg.get("llm_url", args.llm_url),
                        llm_model=cfg.get("llm_model", args.llm_model),
                    )
                    if source == "share":
                        source = "screenshot"
                else:
                    raw = args.file.read_text(encoding="utf-8", errors="replace")
            elif args.text:
                raw = " ".join(args.text)
            elif not sys.stdin.isatty():
                raw = sys.stdin.read()
            else:
                print("Nothing to share. Pass text, --file, or pipe stdin.", file=sys.stderr)
                return 2

            return _ingest_text(
                db, ns, raw,
                source=source,
                rules_path=args.rules,
                cfg=cfg,
                keep_otp=args.keep_otp,
                ttl_override=args.ttl,
                use_llm=args.llm,
                llm_url=args.llm_url,
                llm_model=args.llm_model,
                extra_route_note=route_note,
                as_json=args.json,
            )

        if args.cmd == "clip":
            raw = args.text if args.text is not None else read_clipboard()
            if not raw.strip():
                print("Clipboard is empty.", file=sys.stderr)
                return 2
            return _ingest_text(
                db, ns, raw,
                source="clipboard",
                rules_path=args.rules,
                cfg=cfg,
                use_llm=args.llm,
                as_json=args.json,
            )

        if args.cmd == "find":
            q = " ".join(args.query)
            where = {"kind": args.kind} if args.kind else None
            docs = db.search(q, namespace=ns, tags=args.tag, where=where, limit=args.limit)
            items = [_doc_to_view(d) for d in docs]
            if args.json:
                print(json.dumps(items, indent=2, ensure_ascii=False))
            elif not items:
                print(f"No matches for: {q}")
            else:
                for it in items:
                    _print_compact(it)
            return 0

        if args.cmd == "list":
            where = {"kind": args.kind} if args.kind else None
            docs = db.list_docs(ns, tag=args.tag, where=where, limit=args.limit)
            items = [_doc_to_view(d) for d in docs]
            if args.json:
                print(json.dumps(items, indent=2, ensure_ascii=False))
            elif not items:
                print("Vault is empty.")
            else:
                for it in items:
                    _print_compact(it)
            return 0

        if args.cmd == "get":
            doc = db.get_doc(args.doc_id)
            if not doc:
                print(f"Not found: {args.doc_id}", file=sys.stderr)
                return 1
            view = _doc_to_view(doc)
            if args.json:
                print(json.dumps(view, indent=2, ensure_ascii=False))
            else:
                _print_compact(view)
                print("\n" + view["body"])
            return 0

        if args.cmd == "delete":
            ok = db.delete_doc(args.doc_id)
            db.sql("DELETE FROM expenses WHERE doc_id = ?", (args.doc_id,))
            db.sql("DELETE FROM tasks WHERE doc_id = ?", (args.doc_id,))
            print(f"Deleted {args.doc_id}" if ok else f"Not found: {args.doc_id}")
            return 0 if ok else 1

        if args.cmd == "spend":
            days = None if args.days == 0 else args.days
            summary = compute_spend(db, days=days)
            if args.json:
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            else:
                label = "All time" if days is None else f"Last {days} day(s)"
                print(f"Thal Expense Ledger ({label}) — {summary['count']} txn(s)")
                for cur, t in summary["totals"].items():
                    print(f"  {cur}: spent {t['debit']:,.2f} · received {t['credit']:,.2f}")
                if summary["by_category"]:
                    print("  By category:")
                    for cat, amt in summary["by_category"].items():
                        print(f"    {cat}: {amt:,.2f}")
            return 0

        if args.cmd == "due":
            tasks = list_tasks(db, status="all" if args.all else "open")
            if args.notify:
                script_abs = shlex.quote(str(Path(__file__).resolve()))
                db_arg = shlex.quote(str(db_path.resolve()))
                ns_arg = shlex.quote(ns)
                for t in tasks:
                    if t["status"] == "open" and (t["overdue"] or t["due_at"]):
                        vibrate_android(120)
                        notify_android(
                            "Thal Reminder",
                            t["title"],
                            notif_id=f"thal-task-{t['doc_id']}",
                            action_label="Done",
                            action_cmd=f"python3 {script_abs} --db {db_arg} --ns {ns_arg} done {shlex.quote(t['doc_id'])}",
                        )
            if args.json:
                print(json.dumps(tasks, indent=2, ensure_ascii=False))
            elif not tasks:
                print("No open tasks.")
            else:
                for t in tasks:
                    flag = " [DUE]" if t["overdue"] else ""
                    due = f" · due {t['due_at']}" if t["due_at"] else ""
                    mark = "x" if t["status"] == "done" else " "
                    print(f"[{mark}] {t['doc_id']} — {t['title']}{due}{flag}")
            return 0

        if args.cmd == "done":
            existing = db.sql("SELECT status FROM tasks WHERE doc_id = ?", (args.doc_id,))
            if not existing:
                print(f"Task not found: {args.doc_id}", file=sys.stderr)
                return 1
            db.sql("UPDATE tasks SET status = ? WHERE doc_id = ?", ("done", args.doc_id))
            print(f"Marked task done: {args.doc_id}")
            return 0

        if args.cmd == "digest":
            d = build_digest(db, ns, days=args.days)
            if args.notify:
                totals = d["spend"]["totals"]
                spend_str = " · ".join(f"{c} {t['debit']:g}" for c, t in totals.items()) or "0"
                notify_android(
                    "Thal Morning Digest",
                    f"{d['captured_count']} saved · {d['open_tasks_count']} open tasks · spent {spend_str}",
                    notif_id="thal-digest",
                )
            if args.json:
                print(json.dumps(d, indent=2, ensure_ascii=False))
            else:
                print(f"Thal Digest (last {d['window_days']}d)")
                print(f"  Captured: {d['captured_count']} item(s)")
                print(f"  Open tasks: {d['open_tasks_count']}")
                for cur, t in d["spend"]["totals"].items():
                    print(f"  Spend ({cur}): -{t['debit']:,.2f} / +{t['credit']:,.2f}")
                if d["due_tasks"]:
                    print("  Upcoming:")
                    for t in d["due_tasks"][:5]:
                        print(f"    • {t['title']} ({t['due_at'] or 'no time'})")
            return 0

        if args.cmd == "ui":
            def build_page() -> str:
                docs = db.list_docs(ns, limit=100_000)
                items = [_doc_to_view(d) for d in docs]
                spend = compute_spend(db, days=7)
                tasks = list_tasks(db, status="all")
                return render_offline_ui(items, spend, tasks)

            if args.export:
                page = build_page()
                args.export.parent.mkdir(parents=True, exist_ok=True)
                args.export.write_text(page, encoding="utf-8")
                count = len(db.list_docs(ns, limit=100_000))
                print(f"Exported offline mobile UI ({count} items) to {args.export}")
                return 0

            if args.serve:
                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        html_bytes = build_page().encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(html_bytes)))
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        self.wfile.write(html_bytes)

                    def log_message(self, fmt, *a):
                        pass

                with ReusableTCPServer(("127.0.0.1", args.port), Handler) as httpd:
                    print(f"Thal UI running live at http://127.0.0.1:{args.port} (Ctrl+C to stop)")
                    try:
                        httpd.serve_forever()
                    except KeyboardInterrupt:
                        pass
                return 0

            print("Pass --export <file.html> or --serve.", file=sys.stderr)
            return 2

        if args.cmd == "stats":
            docs = db.list_docs(ns, limit=100_000)
            total = len(docs)
            zero_tok = sum(
                1 for d in docs if "0-token-rules" in (d.get("meta") or {}).get("routed_by", "")
            )
            by_kind: dict[str, int] = {}
            for d in docs:
                k = (d.get("meta") or {}).get("kind", "note")
                by_kind[k] = by_kind.get(k, 0) + 1
            kstats = db.stats()
            summary = {
                "namespace": ns,
                "total_items": total,
                "zero_token_ratio": round(zero_tok / total, 3) if total else 1.0,
                "by_kind": dict(sorted(by_kind.items(), key=lambda kv: -kv[1])),
                "kerydb": kstats,
            }
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                enc = f"encrypted ({kstats['cipher']})" if kstats.get("encrypted") else "plaintext"
                kb = round(kstats.get("total_bytes", 0) / 1024, 1)
                print(f"Thal Vault [KeryDB · {enc}] — {total} items · {kb} KB")
                print(f"0-token routed: {int(summary['zero_token_ratio'] * 100)}%")
                for k, v in summary["by_kind"].items():
                    print(f"  {k}: {v}")
            return 0

        if args.cmd == "export":
            docs = db.list_docs(ns, limit=100_000)
            data = [_doc_to_view(d) for d in docs]
            payload = json.dumps(data, indent=2, ensure_ascii=False)
            if args.out:
                args.out.write_text(payload, encoding="utf-8")
                print(f"Exported {len(data)} items to {args.out}")
            else:
                print(payload)
            return 0

        if args.cmd == "backup":
            args.dest.parent.mkdir(parents=True, exist_ok=True)
            db.backup_to(str(args.dest))
            print(f"Backup written to {args.dest}")
            return 0

        if args.cmd == "verify":
            ok = db.verify()
            print("KeryDB integrity: OK" if ok else "KeryDB integrity: FAILED")
            return 0 if ok else 1

        if args.cmd == "prune":
            removed = db.prune()
            print(f"Pruned {removed} expired item(s).")
            return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
