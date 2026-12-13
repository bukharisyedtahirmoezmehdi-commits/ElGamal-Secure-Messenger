
import secrets
import requests

from crypto import encrypt_text, decrypt_pairs

SERVER = "http://127.0.0.1:8000"

# Educational demonstration parameters
p = 467
g = 2

# Generate Ali's private and public keys
ali_private = secrets.randbelow(p - 3) + 2
ali_public = pow(g, ali_private, p)

# Generate Ahmed's private and public keys
ahmed_private = secrets.randbelow(p - 3) + 2
ahmed_public = pow(g, ahmed_private, p)

# Register Ali using his public key
requests.post(
    SERVER + "/register",
    json={
        "username": "Ali",
        "p": p,
        "g": g,
        "y": ali_public
    }
).raise_for_status()

# Register Ahmed using his public key
requests.post(
    SERVER + "/register",
    json={
        "username": "Ahmed",
        "p": p,
        "g": g,
        "y": ahmed_public
    }
).raise_for_status()

print("Ali and Ahmed registered successfully!")

# Ali writes a message
message = "Hello Ahmed! This is my first encrypted message."

# Encrypt using Ahmed's public key
ciphertext = encrypt_text(
    message,
    (p, g, ahmed_public)
)

print("\nOriginal message:", message)
print("Encrypted message:", ciphertext)

# Send ciphertext to the server
response = requests.post(
    SERVER + "/send",
    json={
        "sender": "Ali",
        "receiver": "Ahmed",
        "ciphertext": ciphertext
    }
)

response.raise_for_status()
print("\nMessage sent successfully!")

# Ahmed receives his encrypted message
response = requests.get(SERVER + "/inbox/Ahmed")
response.raise_for_status()

inbox = response.json()

# Ahmed decrypts using his private key
received_ciphertext = [
    tuple(pair) for pair in inbox[-1]["ciphertext"]
]

decrypted_message = decrypt_pairs(
    received_ciphertext,
    p,
    ahmed_private
)

print("\nAhmed received:", decrypted_message)
print("\nSUCCESS! Encryption and decryption worked.")
