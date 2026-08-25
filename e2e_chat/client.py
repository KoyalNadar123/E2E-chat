"""
client.py — End-to-end encrypted chat client.

Protocol:
  1. Each client generates a fresh RSA-2048 keypair when it starts.
  2. Both clients exchange RSA PUBLIC keys (through the relay server).
  3. The two public keys are compared as byte strings. Whichever client
     has the lexicographically SMALLER public key becomes the
     "initiator" for this run — this is just a deterministic, free way
     for the two sides to agree on a single role without an extra
     round trip; it has no security meaning by itself.
  4. The initiator generates a random AES-256 session key, encrypts it
     with the PEER's RSA public key (RSA-OAEP), and sends it over.
     Only the peer's matching RSA PRIVATE key can decrypt it, so the
     AES key never travels in the clear — this is the "RSA for key
     exchange" step.
  5. From then on every chat message is encrypted with
     AES-256-GCM using the shared session key. GCM is an AEAD
     (authenticated encryption) mode: it gives both confidentiality
     (message is unreadable without the key) AND integrity/authenticity
     (any tampering makes decryption fail loudly) — this is the
     "AES for message encryption" step, and it's why we don't need a
     separate HMAC.
  6. A fresh random 12-byte nonce is used for every message (required
     for GCM security — never reuse a nonce with the same key).

Usage:
    python3 client.py <server_host> <server_port> <your_name>

Example (two terminals on the same machine, after starting server.py):
    python3 client.py 127.0.0.1 5555 Alice
    python3 client.py 127.0.0.1 5555 Bob
"""

import os
import socket
import struct
import sys
import threading

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # bytes, standard for AES-GCM


# ---------------------------------------------------------------------
# Simple length-prefixed framing over TCP.
# TCP is a byte stream with no built-in message boundaries, so every
# frame is sent as: [4-byte big-endian length][payload bytes].
# ---------------------------------------------------------------------

def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    return recv_exact(sock, length)


def main():
    if len(sys.argv) < 4:
        print(f"Usage: python3 {sys.argv[0]} <server_host> <server_port> <your_name>")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])
    username = sys.argv[3]

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    print(f"[{username}] Connected to relay {host}:{port}")

    # --- Step 1: generate this client's RSA keypair ---
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print(f"[{username}] Generated RSA-2048 keypair.")

    # --- Step 2: exchange public keys via the relay ---
    send_frame(sock, pub_bytes)
    peer_pub_bytes = recv_frame(sock)
    peer_public_key = serialization.load_pem_public_key(peer_pub_bytes)
    print(f"[{username}] Exchanged public keys with peer.")

    # --- Step 3: deterministically pick who generates the AES key ---
    is_initiator = pub_bytes < peer_pub_bytes

    oaep_padding = asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    if is_initiator:
        aes_key = AESGCM.generate_key(bit_length=256)
        encrypted_key = peer_public_key.encrypt(aes_key, oaep_padding)
        send_frame(sock, encrypted_key)
        print(f"[{username}] (initiator) Generated AES-256 session key, "
              f"sent it RSA-encrypted to peer.")
    else:
        encrypted_key = recv_frame(sock)
        aes_key = private_key.decrypt(encrypted_key, oaep_padding)
        print(f"[{username}] (responder) Received AES-256 session key, "
              f"decrypted it with RSA private key.")

    aesgcm = AESGCM(aes_key)
    print(f"[{username}] Secure channel established (AES-256-GCM). "
          f"Type '/quit' to exit.\n")

    stop_event = threading.Event()

    def receiver_loop():
        while not stop_event.is_set():
            try:
                frame = recv_frame(sock)
            except (ConnectionError, OSError):
                if not stop_event.is_set():
                    print(f"\n[{username}] Peer disconnected.")
                    stop_event.set()
                break
            nonce, ciphertext = frame[:NONCE_SIZE], frame[NONCE_SIZE:]
            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            except Exception:
                # GCM authentication failed: message was corrupted or
                # tampered with. We refuse to display it.
                print(f"\n[{username}] !! Integrity check FAILED on an "
                      f"incoming message — discarded.")
                continue
            print(f"\rPeer: {plaintext.decode('utf-8')}\n{username}: ", end="", flush=True)

    recv_thread = threading.Thread(target=receiver_loop, daemon=True)
    recv_thread.start()

    try:
        while not stop_event.is_set():
            try:
                msg = input(f"{username}: ")
            except EOFError:
                break
            if msg.strip().lower() == "/quit":
                break
            nonce = os.urandom(NONCE_SIZE)
            ciphertext = aesgcm.encrypt(nonce, msg.encode("utf-8"), None)
            try:
                send_frame(sock, nonce + ciphertext)
            except OSError:
                print(f"[{username}] Connection lost.")
                break
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
        print(f"\n[{username}] Disconnected.")


if __name__ == "__main__":
    main()
