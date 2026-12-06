"""
api.py — single-file FastAPI wrapper for stripeauth.py
─────────────────────────────────────────────────────
Place next to stripeauth.py. Boot with:

    pip install fastapi uvicorn[standard] pydantic aiohttp fake-useragent python-dotenv
    uvicorn api:app --host 0.0.0.0 --port 8000

Endpoints:
    GET  /health   — no auth
    POST /auth     — requires X-API-Key header
    GET  /docs     — auto Swagger
"""

import os
import time
import asyncio
import importlib
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Optional

from dotenv import load_dotenv
load_dotenv()

import logging
import sys
from fastapi import FastAPI, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field, field_validator
import re


# ═══════════════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════════════

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s :: %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("stripeauth_api")


# ═══════════════════════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════════════════════

API_KEYS = {
    k.strip()
    for k in (os.getenv("API_KEYS", "") or "").split(",")
    if k.strip()
}
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))
MAX_CONCURRENT_JOBS = int(os.getenv("MAX_CONCURRENT_JOBS", "10"))


# ═══════════════════════════════════════════════════════════════════════
#  AUTH + RATE LIMIT
# ═══════════════════════════════════════════════════════════════════════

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


def check_rate_limit(api_key: str) -> None:
    now = time.time()
    bucket = _hits[api_key]
    while bucket and bucket[0] < now - _RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded: {RATE_LIMIT_PER_MIN}/min",
        )
    bucket.append(now)


# ═══════════════════════════════════════════════════════════════════════
#  MODELS
# ═══════════════════════════════════════════════════════════════════════

_CARD_RE = re.compile(r"^\d{12,19}\|\d{1,2}\|\d{2,4}\|\d{3,4}$")


class AuthRequest(BaseModel):
    card: str = Field(..., description="cc|mm|yy|cvv")
    site: Optional[str] = Field(
        default=None,
        description="Optional domain override (e.g. 'example.com')",
    )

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
        if not v or "." not in v:
            raise ValueError("Site must be a domain")
        return v


class AuthResponse(BaseModel):
    status: str
    response: str
    cc: str
    site: Optional[str] = None
    elapsed_ms: int


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "1.0.0"


# ═══════════════════════════════════════════════════════════════════════
#  WORKER
# ═══════════════════════════════════════════════════════════════════════

_stripeauth = None
_sem = asyncio.Semaphore(MAX_CONCURRENT_JOBS)


def _load_stripeauth():
    global _stripeauth
    if _stripeauth is None:
        _stripeauth = importlib.import_module("stripeauth")
    return _stripeauth


def _mask_card(card: str) -> str:
    parts = card.split("|")
    if not parts or len(parts[0]) < 8:
        return "****"
    return f"{parts[0][:6]}****{parts[0][-4:]}"


async def run_auth(card: str, site: Optional[str] = None) -> dict:
    mod = _load_stripeauth()
    started = time.time()

    async with _sem:
        original_sites = None
        try:
            if site:
                original_sites = mod.MAU_SITES[:]
                mod.MAU_SITES = [site]

            log.info(f"auth start card={_mask_card(card)} site={site or 'default'}")
            result = await mod.process_stripe_auth(card)
            elapsed_ms = int((time.time() - started) * 1000)
            result["elapsed_ms"] = elapsed_ms

            log.info(
                f"auth done card={_mask_card(card)} "
                f"status={result.get('status')} site={result.get('site')} "
                f"elapsed_ms={elapsed_ms}"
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


# ═══════════════════════════════════════════════════════════════════════
#  APP
# ═══════════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("stripeauth_api starting")
    try:
        _load_stripeauth()
        log.info("stripeauth module preloaded")
    except Exception as e:
        log.warning(f"preload failed: {e}")
    yield
    log.info("stripeauth_api shutting down")


app = FastAPI(
    title="stripeauth API",
    version="1.0.0",
    description="Single-file wrapper for stripeauth.py",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse()


@app.post("/auth", response_model=AuthResponse)
async def auth_endpoint(
    body: AuthRequest,
    api_key: str = Depends(require_api_key),
):
    check_rate_limit(api_key)
    result = await run_auth(body.card, body.site)
    return AuthResponse(
        status=result.get("status", "ERROR"),
        response=result.get("response", ""),
        cc=result.get("cc", body.card),
        site=result.get("site"),
        elapsed_ms=result.get("elapsed_ms", 0),
    )