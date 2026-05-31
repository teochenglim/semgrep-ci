import sqlite3

from flask import Flask, request

app = Flask(__name__)


# ── caught by p/sql-injection taint (request → execute) ──────────────────────
@app.get("/users")
def find_user():
    name = request.args.get("name", "")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return str(cur.fetchall())


# ── caught by custom rule: sqli-python-execute-fstring ───────────────────────
def get_user(name: str):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


# ── caught by custom rule: sqli-python-execute-format ────────────────────────
def search(keyword: str):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM products WHERE name LIKE '%{}%'".format(keyword))
    return cur.fetchall()
