"""
server.py — Relay server for the E2E encrypted chat app.

IMPORTANT: This server is a "dumb" relay. It only forwards raw bytes
between the two connected clients. It never sees an RSA private key,
never sees the AES session key, and never sees plaintext — only
ciphertext passes through it. That is what makes the chat "end-to-end"
encrypted: encryption/decryption happens only at the client endpoints.

Usage:
    python3 server.py [port]
"""

import socket
import sys
import threading

HOST = "0.0.0.0"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5555


def pipe(src: socket.socket, dst: socket.socket, label: str):
    """Continuously forward raw bytes from src to dst."""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def main():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, PORT))
    server_sock.listen(2)
    print(f"[SERVER] Relay listening on {HOST}:{PORT}")
    print("[SERVER] Waiting for exactly 2 clients to connect...")

    conns = []
    addrs = []
    while len(conns) < 2:
        conn, addr = server_sock.accept()
        conns.append(conn)
        addrs.append(addr)
        print(f"[SERVER] Client {len(conns)} connected from {addr}")

    print("[SERVER] Both clients connected. Relaying encrypted traffic "
          "(server cannot read message contents).")

    a, b = conns
    t1 = threading.Thread(target=pipe, args=(a, b, "A->B"), daemon=True)
    t2 = threading.Thread(target=pipe, args=(b, a, "B->A"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    print("[SERVER] Session ended, closing.")
    server_sock.close()


if __name__ == "__main__":
    main()
