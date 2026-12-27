"""Optional single-password login. Active only when VEILNET_PASSWORD is set."""
import asyncio
import hmac
import os
import secrets

from fastapi import APIRouter, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

router = APIRouter()
sessions = set()


async def require_login(request: Request, call_next):
    if (os.getenv("VEILNET_PASSWORD") and request.method != "OPTIONS"
            and request.url.path not in {"/api/v1/login", "/api/v1/health"}
            and request.cookies.get("veilnet") not in sessions):
        return JSONResponse({"detail": "Login required."}, status_code=401)
    return await call_next(request)


@router.post("/api/v1/login")
async def login(response: Response, x_password: str = Header(default="")):
    expected = os.getenv("VEILNET_PASSWORD", "")
    if not hmac.compare_digest(x_password.encode(), expected.encode()):
        await asyncio.sleep(1)
        raise HTTPException(401, "Wrong password.")
    token = secrets.token_urlsafe(32)
    sessions.add(token)
    response.set_cookie("veilnet", token, httponly=True, samesite="strict")
    return {"ok": True}