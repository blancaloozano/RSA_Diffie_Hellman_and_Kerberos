
import time
from cryptography.exceptions import InvalidTag
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for, SKEW

# C2. The service

class Service:

    def __init__(self, name: str, password: str):
        self.name = name
        self.key = string2key(password, salt_for(name))

    def accept(self, ticket: bytes, authenticator: bytes,
               now: float | None = None) -> tuple[str, bytes]:
        """Returns (client name, ap_rep), or raises PermissionError."""

        if now is None:
            now = time.time()

        try:
            ticket_data = unpack(dec(self.key, ticket))
            session_key = bytes.fromhex(ticket_data["skey"])

            auth_data = unpack(dec(session_key, authenticator))

            if auth_data["cname"] != ticket_data["cname"]:
                raise PermissionError("Client name mismatch")

            t = auth_data["t"]

            if abs(t - now) > SKEW:
                raise PermissionError("Invalid timestamp")

            ap_rep = enc(session_key, pack({"t": t}))

            return ticket_data["cname"], ap_rep

        except (InvalidTag, ValueError, KeyError, TypeError) as error:
            raise PermissionError("Invalid ticket or authenticator") from error
