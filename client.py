
import time
from cryptography.exceptions import InvalidTag
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for


# C1. The client

def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key)."""

    key = string2key(password, salt_for(principal))

    preauth = enc(key, pack({"t": time.time()}))

    tgt, enc_part = kdc.as_req(principal, preauth)

    data = unpack(dec(key, enc_part))
    session_key = bytes.fromhex(data["skey"])

    return tgt, session_key


def make_authenticator(key: bytes, cname: str,
                       t: float | None = None) -> tuple[bytes, float]:
    """enc(key, pack({'cname': cname, 't': t})), and the t it used."""

    if t is None:
        t = time.time()

    authenticator = enc(key, pack({"cname": cname, "t": t}))

    return authenticator, t


def tgs_exchange(kdc, tgt, session_key, cname, service) -> tuple[bytes, bytes]:
    """Returns (service_ticket, service_session_key)."""

    authenticator, t = make_authenticator(session_key, cname)

    service_ticket, enc_part = kdc.tgs_req(
        tgt, authenticator, service
    )

    data = unpack(dec(session_key, enc_part))
    service_session_key = bytes.fromhex(data["skey"])

    return service_ticket, service_session_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Mutual authentication: True only if the service proved it holds the key."""

    try:
        data = unpack(dec(service_session_key, ap_rep))

        return data["t"] == t_sent

    except (InvalidTag, ValueError, KeyError, TypeError):
        return False
