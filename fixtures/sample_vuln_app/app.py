"""Intentional defensive security test fixture for verifying audit agents and skeptic disproof."""

import sqlite3
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins="*")

# Intentional test case 1: Hardcoded test API key & debug mode enabled
STRIPE_TEST_API_KEY = "sk-test-sample-fixture-key-9876543210"
app.config["DEBUG"] = True


def get_db():
    return sqlite3.connect(":memory:")


# Intentional test case 2: Unauthenticated sensitive admin endpoint
@app.get("/api/admin/users")
def list_all_users():
    conn = get_db()
    rows = conn.execute("SELECT id, email, role FROM users").fetchall()
    return jsonify({"users": rows})


# Intentional test case 3: SQL injection via f-string interpolation
@app.get("/api/search")
def search_items():
    term = request.args.get("q", "")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, name FROM items WHERE name LIKE '%{term}%'")
    return jsonify({"results": cursor.fetchall()})


# Intentional test case 4: Safe parameterized query (should be REJECTED by skeptic_disproof_agent)
@app.get("/api/items")
def get_item_safe():
    item_id = request.args.get("id", "1")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name FROM items WHERE id = ?", (item_id,))
    return jsonify({"item": cursor.fetchone()})
