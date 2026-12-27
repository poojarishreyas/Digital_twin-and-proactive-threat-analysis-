"""Registration and login."""
import hashlib
import hmac
import os
import time

import jwt
import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="users")


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=8, max_length=200)


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"])


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/register", status_code=201)
def register(body: Credentials):
    salt = os.urandom(16)
    try:
        with connect() as db:
            row = db.execute(
                "INSERT INTO users (email, salt, password_hash) VALUES (%s, %s, %s) RETURNING id",
                (body.email, salt, hash_password(body.password, salt))).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Email already registered")
    return {"id": row[0]}


@app.post("/login")
def login(body: Credentials):
    with connect() as db:
        row = db.execute("SELECT id, salt, password_hash FROM users WHERE email = %s",
                         (body.email,)).fetchone()
    if not row or not hmac.compare_digest(hash_password(body.password, row[1]), row[2]):
        raise HTTPException(401, "Wrong email or password")
    claims = {"sub": str(row[0]), "exp": int(time.time()) + 3600}
    return {"token": jwt.encode(claims, os.environ["JWT_SECRET"], algorithm="HS256")}


# WEAKNESS leaked-secrets: a debug page left in, reachable through the gateway.
@app.get("/debug/config")
def debug_config():
    return dict(os.environ)
