"""Shared, versioned key schedule and enrolled-pair binding for the revision."""

import base64
import binascii
import hashlib
import hmac
import json
from pathlib import Path
from typing import NamedTuple, Optional


REVISION = "gtr-r2-3-v1"
# Fixture identities, assigned during test enrollment, not inferred from a message.
FIXTURE_INITIATOR = "gtr-fixture-peer-a"
FIXTURE_RESPONDER = "gtr-fixture-peer-b"
DEFAULT_SALT = b"qartz-reauth"


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_fields(*fields):
    digest = hashlib.sha256()
    for field in fields:
        data = field if isinstance(field, bytes) else encode(field)
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)
    return digest.digest()


def spki_fingerprint(pem):
    """Fingerprint the DER bytes of a locally enrolled OpenSSL PUBLIC KEY PEM."""
    lines = pem.strip().splitlines()
    if (len(lines) < 3 or lines[0] != b"-----BEGIN PUBLIC KEY-----"
            or lines[-1] != b"-----END PUBLIC KEY-----"):
        raise ValueError("Expected an enrolled SubjectPublicKeyInfo PUBLIC KEY PEM")
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except binascii.Error as exc:
        raise ValueError("Invalid enrolled PUBLIC KEY PEM") from exc
    if not der or der[0] != 0x30:
        raise ValueError("Invalid enrolled SubjectPublicKeyInfo DER")
    return hashlib.sha256(der).digest()


def enrolled_pair(initiator_id, responder_id, initiator_pem, responder_pem):
    if any(not isinstance(x, str) or not x or x != x.strip() for x in
           (initiator_id, responder_id)) or initiator_id == responder_id:
        raise ValueError("Two distinct, non-empty enrolled peer IDs are required")
    i_key = spki_fingerprint(initiator_pem)
    r_key = spki_fingerprint(responder_pem)
    if hmac.compare_digest(i_key, r_key):
        raise ValueError("The two enrolled peers must use distinct static keys")
    return hash_fields(REVISION, "initiator", initiator_id, i_key,
                       "responder", responder_id, r_key)


def binding_from_config(config):
    return enrolled_pair(
        config["initiator_peer_id"], config["responder_peer_id"],
        Path(config["initiator_static_pk"]).read_bytes(),
        Path(config["responder_static_pk"]).read_bytes(),
    )


def transcript_m2(binding, *fields):
    # tr123 and tr-final chain this digest, so no duplicated identity fields.
    return hash_fields("tr12", binding, *fields)


def hkdf32(ikm, info, salt=DEFAULT_SALT):
    prk = hmac.digest(salt, ikm, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


def pre_schedule(chain, ss_e, ss_sj, ss_si, transcript, sid, epoch):
    return hkdf32(hash_fields(chain, ss_e, ss_sj, ss_si, transcript,
                              encode(("gt-r-pre", sid, epoch))), b"pre")


class FinalKeys(NamedTuple):
    session: bytes
    chain: bytes
    confirmation: bytes
    adoption: bytes
    receipt: Optional[bytes]


def final_schedule(kpre, d_sj, d_si, transcript, sid, epoch, *, harness_receipt=False):
    ctx = hash_fields(1, d_sj, d_si, transcript, encode(("gt-r-final", sid, epoch)))
    master = hkdf32(kpre, ctx, b"qartz-final")
    return FinalKeys(hkdf32(master, b"session"), hkdf32(master, b"chain"),
                     hkdf32(master, b"confirm-j"), hkdf32(master, b"adopt"),
                     hkdf32(master, b"ack-receipt") if harness_receipt else None)
