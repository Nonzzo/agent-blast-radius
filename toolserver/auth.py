"""Checks tokens. It never issues them and never passes them on.

A token is a signed statement from an issuer: who is calling, for which customer, what they may do
(scopes), which server it is for (audience) and when it stops working. OAuth is the standard behind this.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from email.message import Message

import jwt

ALGORITHM = "ES256"
MAX_LIFETIME = 3600
CLOCK_SKEW = 5  # seconds two machines may disagree by. Expired tokens live this much longer.
BEARER = re.compile(r"bearer ([A-Za-z0-9_.-]{1,4096})", re.IGNORECASE)


@dataclass(frozen=True)
class Caller:
    subject: str
    customer: str
    role: str  # the customer's own database login
    scopes: frozenset[str]
    token_id: str


class AuthError(Exception):
    """The reason goes to the audit log. The caller only learns that the token was refused."""


@dataclass(frozen=True)
class Auth:
    resource: str
    issuer: str
    public_key: str
    customers: Mapping[str, str]  # customer name in the token -> database login

    def authenticate(self, headers: Message) -> Caller:
        values = headers.get_all("Authorization") or []
        if not values:
            raise AuthError("no token")
        match = BEARER.fullmatch(values[0].strip()) if len(values) == 1 else None
        if not match:
            raise AuthError("malformed header")
        try:
            decoded = jwt.decode_complete(
                match[1], self.public_key, algorithms=[ALGORITHM], audience=self.resource, issuer=self.issuer,
                leeway=CLOCK_SKEW,
                options={"require": ["exp", "iat", "aud", "iss", "sub", "jti"], "strict_aud": True},
            )
        except jwt.PyJWTError as error:
            raise AuthError(type(error).__name__) from None
        header, claims = decoded["header"], decoded["payload"]
        if header.get("typ") != "at+jwt" or not set(header) <= {"alg", "typ", "kid"}:
            raise AuthError("not an access token")
        if type(claims["exp"]) is not int or type(claims["iat"]) is not int:
            raise AuthError("bad claims")
        if claims["exp"] - claims["iat"] > MAX_LIFETIME:
            raise AuthError("lifetime too long")
        customer, scope = claims.get("customer"), claims.get("scope", "")
        texts = (claims["sub"], claims["jti"], customer, scope)
        if not all(isinstance(text, str) and len(text) <= 200 for text in texts):
            raise AuthError("bad claims")
        if customer not in self.customers:
            raise AuthError("unknown customer")
        return Caller(claims["sub"], customer, self.customers[customer], frozenset(scope.split()), claims["jti"])

    def metadata(self, scopes: list[str]) -> dict:
        """Tells clients who issues tokens for this server (RFC 9728)."""
        return {"resource": self.resource, "authorization_servers": [self.issuer], "scopes_supported": scopes,
                "bearer_methods_supported": ["header"]}
