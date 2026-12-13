
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Tuple
from pathlib import Path
import sqlite3
import json

app = FastAPI(title="ElGamal Secure Messaging Server")

# Permanent database location
DB_FILE = Path(__file__).with_name("messaging.db")


# Connect to database
def get_db():
    con = sqlite3.connect(DB_FILE)
    con.row_factory = sqlite3.Row
    return con


# Create database tables
def initialize_database():
    con = get_db()

    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            p INTEGER NOT NULL,
            g INTEGER NOT NULL,
            y INTEGER NOT NULL
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            ciphertext TEXT NOT NULL
        )
    """)

    con.commit()
    con.close()


initialize_database()


class RegisterRequest(BaseModel):
    username: str
    p: int
    g: int
    y: int


class MessageRequest(BaseModel):
    sender: str
    receiver: str
    ciphertext: List[Tuple[int, int]]


@app.get("/")
def home():
    return {
        "message": "ElGamal Messaging Server is running!",
        "database": "SQLite connected"
    }


# Register user
@app.post("/register")
def register(data: RegisterRequest):

    username = data.username.strip()

    if not username:
        raise HTTPException(400, "Username required")

    if data.p < 5 or not 1 < data.g < data.p:
        raise HTTPException(400, "Invalid parameters")

    if not 1 <= data.y < data.p:
        raise HTTPException(400, "Invalid public key")

    con = get_db()

    con.execute("""
        INSERT INTO users (username, p, g, y)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
        p=excluded.p, g=excluded.g, y=excluded.y
    """, (username, data.p, data.g, data.y))

    con.commit()
    con.close()

    return {
        "message": "User registered successfully",
        "username": username
    }


# Show users
@app.get("/users")
def get_users():

    con = get_db()

    rows = con.execute(
        "SELECT username FROM users ORDER BY username"
    ).fetchall()

    con.close()

    return [row["username"] for row in rows]


# Get public key
@app.get("/public-key/{username}")
def get_public_key(username: str):

    con = get_db()

    user = con.execute(
        "SELECT * FROM users WHERE username=?",
        (username,)
    ).fetchone()

    con.close()

    if user is None:
        raise HTTPException(404, "User not registered")

    return {
        "username": user["username"],
        "p": user["p"],
        "g": user["g"],
        "y": user["y"]
    }


# Send encrypted message
@app.post("/send")
def send_message(data: MessageRequest):

    con = get_db()

    sender = con.execute(
        "SELECT username FROM users WHERE username=?",
        (data.sender,)
    ).fetchone()

    receiver = con.execute(
        "SELECT username FROM users WHERE username=?",
        (data.receiver,)
    ).fetchone()

    if sender is None or receiver is None:
        con.close()
        raise HTTPException(404, "User not registered")

    if not data.ciphertext:
        con.close()
        raise HTTPException(400, "Empty message")

    encrypted = json.dumps(data.ciphertext)

    con.execute("""
        INSERT INTO messages (sender, receiver, ciphertext)
        VALUES (?, ?, ?)
    """, (data.sender, data.receiver, encrypted))

    con.commit()
    con.close()

    return {"message": "Encrypted message saved successfully"}


# Receive encrypted messages
@app.get("/inbox/{username}")
def get_inbox(username: str):

    con = get_db()

    user = con.execute(
        "SELECT username FROM users WHERE username=?",
        (username,)
    ).fetchone()

    if user is None:
        con.close()
        raise HTTPException(404, "User not registered")

    rows = con.execute("""
        SELECT sender, ciphertext
        FROM messages
        WHERE receiver=?
        ORDER BY id
    """, (username,)).fetchall()

    con.close()

    return [
        {
            "sender": row["sender"],
            "ciphertext": json.loads(row["ciphertext"])
        }
        for row in rows
    ]

from pathlib import Path
from fastapi.responses import FileResponse

BASE_DIR = Path(__file__).resolve().parent

@app.get("/chat")
def chat_page():
    html_file = BASE_DIR / "chat.html"

    print("SERVER FILE:", Path(__file__).resolve())
    print("HTML FILE:", html_file)
    print("EXISTS:", html_file.exists())

    if not html_file.exists():
        raise HTTPException(404, f"HTML file not found: {html_file}")

    return FileResponse(html_file)



