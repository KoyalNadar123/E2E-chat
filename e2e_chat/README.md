# End-to-End Encrypted Terminal Chat (RSA + AES-GCM)

A two-person terminal chat app where messages are encrypted on one
client and only decrypted on the other. The relay server in the
middle only ever sees ciphertext — it cannot read your messages.

## How it works

| Piece | Purpose |
|---|---|
| **RSA-2048 (OAEP)** | Used once per session, only to safely exchange a random AES key over the network. Slow, but fine for encrypting one small 32-byte key. |
| **AES-256-GCM** | Used for every chat message. Fast, and it's an *authenticated* cipher — it gives you both secrecy (nobody can read it) and integrity (nobody can silently modify it; tampering makes decryption fail). |
| **`server.py`** | A "dumb" relay. Forwards raw bytes between the two clients. Never holds any key. |
| **`client.py`** | Does all the actual cryptography: generates keys, exchanges them, encrypts/decrypts messages. |

### Handshake, step by step

1. Alice and Bob each launch `client.py` and connect to the relay.
2. Each one generates its own **RSA-2048 keypair** locally.
3. They exchange **public keys** through the relay (public keys are
   safe to send in the open — that's the point of asymmetric crypto).
4. To decide who generates the shared session key, the two public
   keys are compared as byte strings — whoever has the
   lexicographically smaller one becomes the "initiator" for this
   run. (This is just a coin-flip trick to avoid an extra network
   round trip; it has no security significance.)
5. The initiator generates a random **AES-256 key**, encrypts it with
   the *peer's* RSA public key, and sends the encrypted blob over.
   Only the peer's matching private key can decrypt it — so the AES
   key itself is never exposed on the wire.
6. From here on, every message is encrypted with
   **AES-256-GCM** using that shared key, with a fresh random 12-byte
   nonce per message (never reuse a nonce with GCM — that's the one
   rule that matters most).

## 1. Setup

```bash
pip install -r requirements.txt
```

(Only dependency: [`cryptography`](https://cryptography.io), the
standard, actively-maintained crypto library for Python.)

## 2. Run it

**Terminal 1 — start the relay server:**
```bash
python3 server.py 5555
```

**Terminal 2 — first client:**
```bash
python3 client.py 127.0.0.1 5555 Alice
```

**Terminal 3 — second client:**
```bash
python3 client.py 127.0.0.1 5555 Bob
```

Once both clients connect, you'll see `Secure channel established`
on both sides. Type messages and press Enter. Type `/quit` to leave.

To run across two different machines instead of one: run `server.py`
on a machine with a reachable IP, and pass that IP as the first
argument to `client.py` on both ends instead of `127.0.0.1`.

## 3. What to check / demo for your submission

- **Confidentiality**: run `tcpdump`/Wireshark on the loopback
  interface (or just note that `server.py` prints nothing about
  message content) while chatting — you'll only see encrypted bytes,
  never plaintext.
- **Integrity**: `test_integration.py` (included) also demonstrates
  that if a single byte of ciphertext is flipped in transit, AES-GCM
  raises `InvalidTag` and the client refuses to display the message,
  instead of showing garbage or wrong text.
- **Key exchange**: the AES session key is generated fresh every run
  and is only ever transmitted RSA-encrypted — it's never sent, or
  even derivable, in plaintext.

## 4. Notes / things you could extend for extra credit

- Currently supports exactly 2 clients per server run. You could
  extend `server.py` to a hub-and-spoke model for group chat (each
  pair would still need to do its own RSA/AES handshake — E2E group
  chat is a good bit more involved).
- No persistent identity: if you restart a client, it gets a brand
  new RSA keypair, so there's no protection against someone
  impersonating "Alice" on a fresh connection (no authentication of
  *who* holds a key, just that messages between the two current
  parties are private). Digital signatures (RSA-PSS) over each
  public key, verified against a previously-trusted key, would add
  that.
- No forward secrecy: one AES key is used for the whole session. A
  Diffie-Hellman-based design (e.g. X25519, ideally with periodic
  re-keying like Signal's "double ratchet") would mean that
  compromising one session's key doesn't expose past sessions.
- `test_integration.py` is a self-contained smoke test — run
  `python3 test_integration.py` any time you change the code to make
  sure the handshake and message exchange still work.
