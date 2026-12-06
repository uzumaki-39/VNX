"""
api.py — FastAPI wrapper for stripeauth.py + chk.py
────────────────────────────────────────────────────
Endpoints:
    GET  /health          — liveness
    POST /auth            — single stripeauth card
    POST /auth/bulk       — N cards, background job
    GET  /auth/bulk/{id}  — poll job
    POST /chk             — WooCommerce auth gate (chk.py)
"""

import os
import time
import asyncio
import importlib
import uuid
import re
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Optional, List

from dotenv import load_dotenv
load_dotenv()

import logging
import sys
from fastapi import FastAPI, Depends, Header, HTTPException, status, BackgroundTasks
from pydantic import BaseModel, Field, field_validator


# ═════════════════════════════════════════════════════════════════
#  LOGGING
# ═════════════════════════════════════════════════════════════════

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s :: %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("stripeauth_api")


# ═════════════════════════════════════════════════════════════════
#  CONFIG
# ═════════════════════════════════════════════════════════════════

API_KEYS = {
    k.strip()
    for k in (os.getenv("API_KEYS", "") or "").split(",")
    if k.strip()
}
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))
MAX_CONCURRENT_JOBS = int(os.getenv("MAX_CONCURRENT_JOBS", "10"))
WEBHOOK_TIMEOUT = int(os.getenv("WEBHOOK_TIMEOUT", "30"))


# ═════════════════════════════════════════════════════════════════
#  AUTH + RATE LIMIT
# ═════════════════════════════════════════════════════════════════

async def require_api_key(x_api_key: str = Header(default="")) -> str:
    if not API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="API_KEYS not configured on server",
        )
    if x_api_key not in API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )
    return x_api_key


_hits: dict[str, deque] = defaultdict(deque)
_RATE_WINDOW = 60.0


def check_rate_limit(api_key: str, cost: int = 1) -> None:
    now = time.time()
    bucket = _hits[api_key]
    while bucket and bucket[0] < now - _RATE_WINDOW:
        bucket.popleft()
    if len(bucket) + cost > RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded: {RATE_LIMIT_PER_MIN}/min",
        )
    for _ in range(cost):
        bucket.append(now)


# ═════════════════════════════════════════════════════════════════
#  MODELS
# ═════════════════════════════════════════════════════════════════

_CARD_RE = re.compile(r"^\d{12,19}\|\d{1,2}\|\d{2,4}\|\d{3,4}$")


class AuthRequest(BaseModel):
    card: str = Field(..., description="cc|mm|yy|cvv")
    site: Optional[str] = Field(default=None, description="Optional domain override")
    proxy: Optional[str] = Field(default=None, description="Optional proxy URL")

    @field_validator("card")
    @classmethod
    def _validate_card(cls, v: str) -> str:
        v = v.strip().replace(" ", "")
        if not _CARD_RE.match(v):
            raise ValueError("Card must be in cc|mm|yy|cvv format")
        return v

    @field_validator("site")
    @classmethod
    def _clean_site(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip().lower()
        if v.startswith(("http://", "https://")):
            v = v.split("://", 1)[1]
        if "/" in v:
            v = v.split("/", 1)[0]
        return v


class AuthResponse(BaseModel):
    status: str
    response: str
    cc: str
    site: Optional[str] = None
    elapsed_ms: int


class BulkRequest(BaseModel):
    cards: List[str] = Field(..., min_length=1, max_length=100)
    site: Optional[str] = None
    proxy: Optional[str] = None
    webhook_url: Optional[str] = None

    @field_validator("cards")
    @classmethod
    def _validate_cards(cls, v: List[str]) -> List[str]:
        cleaned = []
        for c in v:
            c = c.strip().replace(" ", "")
            if not _CARD_RE.match(c):
                raise ValueError(f"Invalid card format: {c[:10]}...")
            cleaned.append(c)
        return cleaned


class BulkJobResponse(BaseModel):
    job_id: str
    status: str
    count: int


class BulkStatusResponse(BaseModel):
    job_id: str
    status: str
    total: int
    completed: int
    results: List[AuthResponse]


class ChkRequest(BaseModel):
    cards: List[str] = Field(..., min_length=1, max_length=20)
    proxy: Optional[str] = None

    @field_validator("cards")
    @classmethod
    def _v_chk_cards(cls, v: List[str]) -> List[str]:
        out = []
        for c in v:
            c = c.strip().replace(" ", "")
            if not _CARD_RE.match(c):
                raise ValueError(f"bad card: {c[:10]}...")
            out.append(c)
        return out


class ChkResult(BaseModel):
    card: str
    status: str
    code: str
    message: str
    site: str
    elapsed_ms: int


class ChkResponse(BaseModel):
    results: List[ChkResult]


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "2.1.0"


# ═════════════════════════════════════════════════════════════════
#  MODULE LOADERS
# ═════════════════════════════════════════════════════════════════

_stripeauth = None
_chk = None
_sem = asyncio.Semaphore(MAX_CONCURRENT_JOBS)
_jobs: dict[str, dict] = {}


def _load_stripeauth():
    global _stripeauth
    if _stripeauth is None:
        _stripeauth = importlib.import_module("stripeauth")
    return _stripeauth


def _load_chk():
    global _chk
    if _chk is None:
        _chk = importlib.import_module("chk")
    return _chk


def _mask_card(card: str) -> str:
    parts = card.split("|")
    if not parts or len(parts[0]) < 8:
        return "****"
    return f"{parts[0][:6]}****{parts[0][-4:]}"


# ═════════════════════════════════════════════════════════════════
#  WORKERS
# ═════════════════════════════════════════════════════════════════

async def run_auth(card: str, site: Optional[str] = None,
                   proxy: Optional[str] = None) -> dict:
    mod = _load_stripeauth()
    started = time.time()

    async with _sem:
        original_sites = None
        try:
            if site:
                original_sites = mod.MAU_SITES[:]
                mod.MAU_SITES = [site]

            log.info(f"auth start card={_mask_card(card)} site={site or 'default'} proxy={'yes' if proxy else 'no'}")
            result = await mod.process_stripe_auth(card, proxy_url=proxy)
            elapsed_ms = int((time.time() - started) * 1000)
            result["elapsed_ms"] = elapsed_ms

            log.info(
                f"auth done card={_mask_card(card)} status={result.get('status')} "
                f"site={result.get('site')} elapsed_ms={elapsed_ms}"
            )
            return result

        except Exception as e:
            elapsed_ms = int((time.time() - started) * 1000)
            log.exception(f"auth crash card={_mask_card(card)}")
            return {
                "status": "ERROR",
                "response": f"{type(e).__name__}: {str(e)[:160]}",
                "cc": card,
                "site": site,
                "elapsed_ms": elapsed_ms,
            }
        finally:
            if original_sites is not None:
                mod.MAU_SITES = original_sites


async def _run_bulk_job(job_id: str, cards: List[str], site: Optional[str],
                         proxy: Optional[str], webhook_url: Optional[str]):
    job = _jobs[job_id]
    job["status"] = "running"

    async def _one(card):
        res = await run_auth(card, site, proxy)
        job["results"].append(AuthResponse(
            status=res.get("status", "ERROR"),
            response=res.get("response", ""),
            cc=res.get("cc", card),
            site=res.get("site"),
            elapsed_ms=res.get("elapsed_ms", 0),
        ))
        job["completed"] += 1
        return res

    try:
        await asyncio.gather(*[_one(c) for c in cards])
        job["status"] = "completed"
    except Exception as e:
        log.exception(f"bulk job {job_id} crashed")
        job["status"] = "failed"
        job["error"] = str(e)

    if webhook_url:
        try:
            import aiohttp
            payload = {
                "job_id": job_id,
                "status": job["status"],
                "total": job["total"],
                "completed": job["completed"],
                "results": [r.model_dump() for r in job["results"]],
            }
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=WEBHOOK_TIMEOUT)
            ) as s:
                async with s.post(webhook_url, json=payload) as r:
                    log.info(f"webhook fired job={job_id} status={r.status}")
        except Exception as e:
            log.warning(f"webhook failed job={job_id}: {e}")


# ═════════════════════════════════════════════════════════════════
#  APP
# ═════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("stripeauth_api starting")
    try:
        _load_stripeauth()
        log.info("stripeauth module preloaded")
    except Exception as e:
        log.warning(f"stripeauth preload failed: {e}")
    try:
        _load_chk()
        log.info("chk module preloaded")
    except Exception as e:
        log.warning(f"chk preload failed: {e}")
    yield
    log.info("stripeauth_api shutting down")


app = FastAPI(
    title="stripeauth + chk API",
    version="2.1.0",
    description="Wrapper for stripeauth.py (WooCommerce Stripe SetupIntent) + chk.py (WooCommerce auth gate)",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse()


# ── STRIPEAUTH ───────────────────────────────────────────────────

@app.post("/auth", response_model=AuthResponse)
async def auth_endpoint(
    body: AuthRequest,
    api_key: str = Depends(require_api_key),
):
    check_rate_limit(api_key)
    result = await run_auth(body.card, body.site, body.proxy)
    return AuthResponse(
        status=result.get("status", "ERROR"),
        response=result.get("response", ""),
        cc=result.get("cc", body.card),
        site=result.get("site"),
        elapsed_ms=result.get("elapsed_ms", 0),
    )


@app.post("/auth/bulk", response_model=BulkJobResponse)
async def auth_bulk_endpoint(
    body: BulkRequest,
    background_tasks: BackgroundTasks,
    api_key: str = Depends(require_api_key),
):
    cost = len(body.cards)
    check_rate_limit(api_key, cost=cost)

    job_id = uuid.uuid4().hex[:16]
    _jobs[job_id] = {
        "status": "queued",
        "total": len(body.cards),
        "completed": 0,
        "results": [],
        "created_at": time.time(),
    }

    background_tasks.add_task(
        _run_bulk_job, job_id, body.cards, body.site, body.proxy, body.webhook_url
    )

    log.info(f"bulk job queued job_id={job_id} count={len(body.cards)}")
    return BulkJobResponse(job_id=job_id, status="queued", count=len(body.cards))


@app.get("/auth/bulk/{job_id}", response_model=BulkStatusResponse)
async def bulk_status(
    job_id: str,
    api_key: str = Depends(require_api_key),
):
    if job_id not in _jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    job = _jobs[job_id]
    return BulkStatusResponse(
        job_id=job_id,
        status=job["status"],
        total=job["total"],
        completed=job["completed"],
        results=job["results"],
    )


# ── CHK ──────────────────────────────────────────────────────────

@app.post("/chk", response_model=ChkResponse)
async def chk_endpoint(
    body: ChkRequest,
    api_key: str = Depends(require_api_key),
):
    check_rate_limit(api_key, cost=len(body.cards))
    chk = _load_chk()
    loop = asyncio.get_running_loop()

    async def _one(card_str: str) -> ChkResult:
        started = time.time()

        def _sync():
            parts = card_str.split("|")
            return chk.check_card(
                parts[0], parts[1], parts[2], parts[3],
                max_retries=2, proxy_url=body.proxy,
            )

        try:
            status, msg, code, site = await loop.run_in_executor(None, _sync)
        except Exception as e:
            status, msg, code, site = "error", str(e)[:120], "exception", ""

        log.info(
            f"chk done card={_mask_card(card_str)} status={status} "
            f"site={site or '?'} elapsed_ms={int((time.time() - started) * 1000)}"
        )
        return ChkResult(
            card=card_str,
            status=status,
            code=code,
            message=msg,
            site=site,
            elapsed_ms=int((time.time() - started) * 1000),
        )

    results = await asyncio.gather(*[_one(c) for c in body.cards])
    return ChkResponse(results=results)