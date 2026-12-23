"""Local token issuer for tests. Not a login server: whoever can run it can be anyone.

The private key stays on the Mac in var/ (gitignored). The VM only gets the public key.

  uv run python issuer.py --init                                 make the key pair if missing
  uv run python issuer.py --customer acme-fake --scope "db:read"  print a token, valid for 1 hour
"""

import argparse
import os
import secrets
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

RESOURCE = "http://127.0.0.1:8765/mcp"
ISSUER = "https://issuer.invalid"
FOLDER = Path(__file__).parent / "var"
PRIVATE, PUBLIC = FOLDER / "issuer.pem", FOLDER / "issuer-public.pem"


def new_key() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return private.decode(), public.decode()


def init() -> None:
    FOLDER.mkdir(exist_ok=True)
    if PRIVATE.exists() and PUBLIC.exists():
        return
    private, public = new_key()
    with os.fdopen(os.open(PRIVATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        file.write(private)
    PUBLIC.write_text(public)


def make_token(private_key: str, customer: str, scope: str, *, headers: dict | None = None,
               algorithm: str = "ES256", **claims) -> str:
    """Tests pass extra claims to make wrong tokens. A claim set to None is left out."""
    now = int(time.time())
    payload = {"iss": ISSUER, "aud": RESOURCE, "sub": f"agent@{customer}", "customer": customer, "scope": scope,
               "iat": now, "exp": now + 3600, "jti": secrets.token_hex(8)} | claims
    payload = {name: value for name, value in payload.items() if value is not None}
    return jwt.encode(payload, private_key, algorithm=algorithm, headers={"typ": "at+jwt"} | (headers or {}))


def token(customer: str, scope: str, **options) -> str:
    return make_token(PRIVATE.read_text(), customer, scope, **options)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--init", action="store_true")
    parser.add_argument("--customer")
    parser.add_argument("--scope", default="echo db:read")
    arguments = parser.parse_args()
    init()
    if arguments.customer:
        print(token(arguments.customer, arguments.scope))
