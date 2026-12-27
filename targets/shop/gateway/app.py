"""Public entry point: forwards /api/<service>/... to the matching service."""
import os

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

app = FastAPI(title="gateway")
client = httpx.AsyncClient(timeout=10)
UPSTREAM = {name: os.environ[f"{name.upper()}_URL"] for name in ("users", "orders", "payments")}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.api_route("/api/{service}/{path:path}", methods=["GET", "POST"])
async def forward(service: str, path: str, request: Request):
    if service not in UPSTREAM:
        raise HTTPException(404, "Unknown service")
    headers = {k: v for k, v in request.headers.items() if k in ("authorization", "content-type")}
    try:
        reply = await client.request(request.method, f"{UPSTREAM[service]}/{path}", headers=headers,
                                     params=request.query_params, content=await request.body())
    except httpx.HTTPError:
        raise HTTPException(502, f"{service} is unavailable")
    return Response(reply.content, reply.status_code,
                    media_type=reply.headers.get("content-type"))
