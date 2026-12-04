
import time
from cryptography.exceptions import InvalidTag
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for, SKEW

# C2. The service


# C2. The service

class Service:

    def __init__(self, name: str, password: str):
        self.name = name
        self.key = string2key(password, salt_for(name))

        # C3. The replay cache
        self.replay_cache = {}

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

            if not abs(t - now) <= SKEW:
                raise PermissionError("Invalid timestamp")

            # C3. Remove expired cache entries
            self.replay_cache = {
                auth: expiry
                for auth, expiry in self.replay_cache.items()
                if expiry >= now
            }

            # Reject repeated authenticators
            if authenticator in self.replay_cache:
                raise PermissionError("Replay detected")

            # Store the accepted authenticator
            self.replay_cache[authenticator] = t + SKEW

            ap_rep = enc(session_key, pack({"t": t}))

            return ticket_data["cname"], ap_rep

        except (InvalidTag, ValueError, KeyError, TypeError) as error:
            raise PermissionError("Invalid ticket or authenticator") from error


if __name__ == "__main__":
    from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD
    from client import as_exchange, tgs_exchange, make_authenticator

    print("--- C3: Replay attack after the fix ---")

    kdc = build_realm()

    tgt, session_key = as_exchange(
        kdc, "alice", "Primavera-2026!"
    )

    ticket, service_session_key = tgs_exchange(
        kdc, tgt, session_key, "alice", SERVICE
    )

    service = Service(SERVICE, SERVICE_PASSWORD)

    now = time.time()

    authenticator, t = make_authenticator(
        service_session_key, "alice", now
    )

    cname, ap_rep = service.accept(
        ticket, authenticator, now
    )

    print("First authentication: Accepted as", cname)

    try:
        service.accept(ticket, authenticator, now + 1)
        print("Replay authentication: Accepted")

    except PermissionError as error:
        print("Replay authentication: Rejected -", error)

    fresh_authenticator, t = make_authenticator(
        service_session_key, "alice", now + 2
    )

    cname, ap_rep = service.accept(
        ticket, fresh_authenticator, now + 2
    )

    print("Fresh authentication: Accepted as", cname)

    # Replay cache size experiment
    print("\n--- C3: Replay cache simulation ---")

    service = Service(SERVICE, SERVICE_PASSWORD)

    for i in range(1200):
        current_time = now + i

        authenticator, t = make_authenticator(
            service_session_key, "alice", current_time
        )

        service.accept(
            ticket, authenticator, current_time
        )

    print("Simulation duration: 1200 seconds")
    print("Authentications: 1200")
    print("Final cache size:", len(service.replay_cache))
