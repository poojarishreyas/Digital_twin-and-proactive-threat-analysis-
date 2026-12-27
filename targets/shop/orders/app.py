"""Placing and viewing orders."""
import os

import httpx
import jwt
import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="orders")


class NewOrder(BaseModel):
    product_id: int
    address: str = Field(min_length=5, max_length=500)


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"])


def current_user(authorization: str = Header(default="")) -> int:
    try:
        token = authorization.removeprefix("Bearer ")
        return int(jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(401, "Please log in")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/products")
def products():
    with connect() as db:
        rows = db.execute("SELECT id, name, price_paise FROM products ORDER BY id").fetchall()
    return [{"id": r[0], "name": r[1], "price_paise": r[2]} for r in rows]


@app.post("/orders", status_code=201)
def create(body: NewOrder, user: int = Depends(current_user)):
    with connect() as db:
        product = db.execute("SELECT price_paise FROM products WHERE id = %s",
                             (body.product_id,)).fetchone()
        if not product:
            raise HTTPException(404, "No such product")
        try:
            reply = httpx.post(f"{os.environ['PAYMENTS_URL']}/charge",
                               json={"amount_paise": product[0]}, timeout=8)
            status = reply.raise_for_status().json()["status"]
        except (httpx.HTTPError, KeyError, ValueError):
            status = "pending"
        row = db.execute(
            "INSERT INTO orders (user_id, product_id, address, payment_status) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (user, body.product_id, body.address, status)).fetchone()
    return {"id": row[0], "payment_status": status}


# WEAKNESS missing-authorisation: any logged-in user can read anyone's order.
@app.get("/orders/{order_id}")
def read(order_id: int, user: int = Depends(current_user)):
    with connect() as db:
        row = db.execute("SELECT id, user_id, address, payment_status FROM orders WHERE id = %s",
                         (order_id,)).fetchone()
    if not row:
        raise HTTPException(404, "No such order")
    return {"id": row[0], "user_id": row[1], "address": row[2], "payment_status": row[3]}
