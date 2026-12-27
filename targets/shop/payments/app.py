"""Charges cards through an outside bank API."""
import os

import httpx
from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="payments")


class Charge(BaseModel):
    amount_paise: int = Field(gt=0)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/charge")
def charge(body: Charge):
    try:
        reply = httpx.post(os.environ["BANK_URL"], json=body.model_dump(), timeout=4,
                           headers={"Authorization": f"Bearer {os.environ['BANK_API_KEY']}"})
        reply.raise_for_status()
        return {"status": "paid"}
    except httpx.HTTPError:
        return {"status": "pending"}
