"""
razor_bot — standalone Telegram bot for the Authorize.net kill gate.
Command: /kill <card1> <card2> ... <card10> [--amount=N]
Calls razor.py on the API VPS over HTTP.
"""

import os
import re
import asyncio
import logging
import sys
from concurrent.futures import ThreadPoolExecutor

import requests
from dotenv import load_dotenv
from telegram import Update
from telegram.ext import (
    Application, CommandHandler, ContextTypes,
)

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
OWNER_ID = int(os.getenv("OWNER_ID", "0"))
RAZOR_API_URL = (os.getenv("RAZOR_API_URL", "") or "").rstrip("/")
RAZOR_API_KEY = os.getenv("RAZOR_API_KEY", "")
DEFAULT_AMOUNT = float(os.getenv("DEFAULT_AMOUNT", "10"))
MAX_CARDS = int(os.getenv("MAX_CARDS", "10"))

if not BOT_TOKEN:
    raise SystemExit("BOT_TOKEN missing in .env")
if not RAZOR_API_URL:
    raise SystemExit("RAZOR_API_URL missing in .env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s :: %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("razor_bot")

_executor = ThreadPoolExecutor(max_workers=20)


# ═════════════════════════════════════════════════════════════════
#  CARD PARSER
# ═════════════════════════════════════════════════════════════════

def parse_card(line: str):
    """Parse 'cc|mm|yy|cvv' or 'cc|mm|yyyy|cvv'. Returns dict or None."""
    line = line.strip().replace(" ", "")
    if not line:
        return None
    parts = [p for p in re.split(r"[|:;/\s]+", line) if p]
    if len(parts) < 4:
        return None
    try:
        cc = re.sub(r"\D", "", parts[0])
        mm = parts[1].zfill(2)
        yy = parts[2]
        if len(yy) == 2:
            yy_full = "20" + yy
        elif len(yy) == 4:
            yy_full = yy
        else:
            return None
        cvv = parts[3]
        if not (13 <= len(cc) <= 19):
            return None
        if not (1 <= int(mm) <= 12):
            return None
        if not (3 <= len(cvv) <= 4):
            return None
        return {
            "card": cc, "month": mm, "year": yy_full, "cvv": cvv,
            "formatted": f"{cc}|{mm}|{yy[-2:]}|{cvv}",
        }
    except (ValueError, IndexError):
        return None


# ═════════════════════════════════════════════════════════════════
#  RAZOR API CALL
# ═════════════════════════════════════════════════════════════════

def _call_razor(card: dict, amount: float) -> dict:
    """Sync call to razor.py /kill. Runs in thread pool."""
    try:
        headers = {}
        if RAZOR_API_KEY:
            headers["X-API-Key"] = RAZOR_API_KEY

        r = requests.get(
            f"{RAZOR_API_URL}/kill",
            params={"cc": card["formatted"], "amount": str(amount)},
            headers=headers,
            timeout=90,
        )
        if r.status_code != 200:
            return {
                "verdict": "ERROR",
                "reason": f"HTTP {r.status_code}: {r.text[:120]}",
                "code": "http_error",
                "bin_info": {},
            }

        data = r.json()
        verdict = (data.get("verdict") or "UNKNOWN").upper()
        reason = data.get("reason", "")
        bin_info = data.get("bin_info", {}) or {}

        code_map = {
            "CHARGED": "approved",
            "LIVE": "live",
            "3DS": "3ds_required",
            "DEAD": "declined",
            "ERROR": "razor_error",
            "UNKNOWN": "unknown",
            "MIXED": "mixed",
        }
        return {
            "verdict": verdict,
            "reason": reason,
            "code": code_map.get(verdict, verdict.lower()),
            "bin_info": bin_info,
        }

    except requests.exceptions.Timeout:
        return {"verdict": "ERROR", "reason": "razor timeout", "code": "timeout", "bin_info": {}}
    except requests.exceptions.ConnectionError as e:
        return {"verdict": "ERROR", "reason": f"unreachable: {str(e)[:120]}", "code": "conn_error", "bin_info": {}}
    except Exception as e:
        return {"verdict": "ERROR", "reason": str(e)[:160], "code": "exception", "bin_info": {}}


async def run_card(card: dict, amount: float) -> dict:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_executor, _call_razor, card, amount)


# ═════════════════════════════════════════════════════════════════
#  FORMATTING
# ═════════════════════════════════════════════════════════════════

def fmt_result(card: dict, api: dict, elapsed: float) -> str:
    verdict = api["verdict"]
    emoji = {
        "CHARGED": "✅", "LIVE": "🟢", "3DS": "🔐",
        "DEAD": "❌", "ERROR": "⚠️", "UNKNOWN": "•", "MIXED": "🟡",
    }.get(verdict, "•")

    reason = (api["reason"] or "-")[:80]
    bin_info = api.get("bin_info") or {}
    bin_line = ""
    if bin_info.get("bank") and bin_info.get("bank") != "UNKNOWN":
        bank = bin_info["bank"]
        country = bin_info.get("country", "?")
        flag = bin_info.get("flag", "")
        bin_line = f"\n   {flag} {bank} — {country}"

    return (
        f"{emoji} `{card['formatted']}` — *{verdict}* ({elapsed:.1f}s)\n"
        f"   `{reason}`{bin_line}"
    )


# ═════════════════════════════════════════════════════════════════
#  COMMANDS
# ═════════════════════════════════════════════════════════════════

async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "*razor_bot*\n\n"
        "Usage:\n"
        "`/kill <card1> <card2> ... <card10>`\n"
        "`/kill --amount=25 <card1> ...`\n\n"
        "Card format: `cc|mm|yy|cvv` or `cc|mm|yyyy|cvv`\n"
        f"Default amount: ${DEFAULT_AMOUNT:.2f}\n"
        f"Max cards per command: {MAX_CARDS}",
        parse_mode="Markdown",
    )


async def cmd_kill(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Usage: /kill [--amount=N] <card1> <card2> ... <card10>"""
    if not ctx.args:
        return await update.message.reply_text(
            "Usage: `/kill [--amount=N] <card1> ... <card10>`",
            parse_mode="Markdown",
        )

    # Owner check
    uid = update.effective_user.id
    if OWNER_ID and uid != OWNER_ID:
        return await update.message.reply_text("⛔ Not authorized.")

    # Parse --amount
    amount = DEFAULT_AMOUNT
    raw_cards = []
    for arg in ctx.args:
        if arg.startswith("--amount="):
            try:
                amount = float(arg.split("=", 1)[1])
            except ValueError:
                return await update.message.reply_text("Invalid --amount value.")
        else:
            raw_cards.append(arg)

    if not raw_cards:
        return await update.message.reply_text("No cards provided.")

    # Parse cards
    cards = []
    bad = 0
    for raw in raw_cards:
        c = parse_card(raw)
        if c:
            cards.append(c)
        else:
            bad += 1

    if bad:
        await update.message.reply_text(f"⚠️ Skipped {bad} malformed card(s).")
    if not cards:
        return await update.message.reply_text("No valid cards.")
    if len(cards) > MAX_CARDS:
        return await update.message.reply_text(
            f"Max {MAX_CARDS} cards per command (got {len(cards)})."
        )

    msg = await update.message.reply_text(
        f"⚡ Killing {len(cards)} card(s) @ ${amount:.2f}\nWorking...",
    )

    # Run all cards concurrently
    tasks = [run_card(c, amount) for c in cards]
    api_results = await asyncio.gather(*tasks, return_exceptions=True)

    lines = []
    charged = 0
    for card, res in zip(cards, api_results):
        if isinstance(res, Exception):
            res = {"verdict": "ERROR", "reason": str(res)[:120], "code": "exception", "bin_info": {}}
        if res["verdict"] == "CHARGED":
            charged += 1
        lines.append(fmt_result(card, res, 0))  # elapsed unknown per-card at bulk level

    header = f"*{charged}/{len(cards)} charged* @${amount:.2f}\n\n"
    body = header + "\n".join(lines)

    if len(body) > 3900:
        body = body[:3900] + "\n…"

    try:
        await msg.edit_text(body, parse_mode="Markdown")
    except Exception as e:
        log.error(f"edit failed: {e}")
        await update.message.reply_text(body[:3900])


async def cmd_health(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Ping the razor API."""
    loop = asyncio.get_running_loop()
    try:
        r = await loop.run_in_executor(
            _executor,
            lambda: requests.get(f"{RAZOR_API_URL}/health", timeout=10),
        )
        if r.status_code == 200:
            data = r.json()
            await update.message.reply_text(
                f"✅ API live\n`{RAZOR_API_URL}`\ntarget: {data.get('target', '?')}",
                parse_mode="Markdown",
            )
        else:
            await update.message.reply_text(f"⚠️ API HTTP {r.status_code}")
    except Exception as e:
        await update.message.reply_text(f"❌ API unreachable: {str(e)[:120]}")


# ═════════════════════════════════════════════════════════════════
#  MAIN
# ═════════════════════════════════════════════════════════════════

def main():
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_start))
    app.add_handler(CommandHandler("kill", cmd_kill))
    app.add_handler(CommandHandler("health", cmd_health))

    log.info(f"razor_bot starting — API: {RAZOR_API_URL}")
    app.run_polling(drop_pending_updates=True, allowed_updates=["message"])


if __name__ == "__main__":
    main()