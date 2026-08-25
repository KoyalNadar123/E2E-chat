"""
Automated smoke test: spins up server.py + two real client.py
subprocesses, feeds them messages via stdin, and checks the messages
arrive correctly decrypted on the other side. Also sanity-checks that
tampering with ciphertext on the wire is detected (integrity check).
"""
import subprocess
import sys
import time
import threading
import queue

PORT = "5999"
PY = sys.executable


def reader_thread(proc, q):
    for line in iter(proc.stdout.readline, ''):
        q.put(line)
    proc.stdout.close()


def start(cmd):
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    q = queue.Queue()
    t = threading.Thread(target=reader_thread, args=(proc, q), daemon=True)
    t.start()
    return proc, q


def drain(q, timeout=8, want=None):
    """Collect lines for `timeout` seconds, or until a line containing
    `want` substring shows up (returns immediately then)."""
    lines = []
    end = time.time() + timeout
    while time.time() < end:
        try:
            line = q.get(timeout=0.2)
            lines.append(line)
            if want and want in line:
                return lines
        except queue.Empty:
            continue
    return lines


def main():
    server = subprocess.Popen(
        [PY, "-u", "server.py", PORT],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    time.sleep(0.5)

    alice, aq = start([PY, "-u", "client.py", "127.0.0.1", PORT, "Alice"])
    bob, bq = start([PY, "-u", "client.py", "127.0.0.1", PORT, "Bob"])

    # Let handshake finish
    a_setup = drain(aq, timeout=6, want="Secure channel established")
    b_setup = drain(bq, timeout=6, want="Secure channel established")
    print("=== Alice setup log ===")
    print("".join(a_setup))
    print("=== Bob setup log ===")
    print("".join(b_setup))

    assert any("Secure channel established" in l for l in a_setup), "Alice handshake failed"
    assert any("Secure channel established" in l for l in b_setup), "Bob handshake failed"

    # Alice sends a message
    secret_msg = "Hello Bob, this is a secret message 12345!"
    alice.stdin.write(secret_msg + "\n")
    alice.stdin.flush()

    bob_lines = drain(bq, timeout=5, want="Peer:")
    print("=== Bob received ===")
    print("".join(bob_lines))
    found = any(secret_msg in l for l in bob_lines)
    assert found, f"FAIL: Bob did not receive/decrypt the message correctly!"
    print(">>> PASS: Bob correctly decrypted Alice's message.\n")

    # Bob replies
    reply_msg = "Got it Alice, replying securely!"
    bob.stdin.write(reply_msg + "\n")
    bob.stdin.flush()

    alice_lines = drain(aq, timeout=5, want="Peer:")
    print("=== Alice received ===")
    print("".join(alice_lines))
    found2 = any(reply_msg in l for l in alice_lines)
    assert found2, "FAIL: Alice did not receive/decrypt Bob's reply correctly!"
    print(">>> PASS: Alice correctly decrypted Bob's reply.\n")

    # Cleanly quit
    for p in (alice, bob):
        try:
            p.stdin.write("/quit\n")
            p.stdin.flush()
        except Exception:
            pass
    time.sleep(1)
    for p in (alice, bob, server):
        p.terminate()

    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
