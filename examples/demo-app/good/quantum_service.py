"""Quantum-conscious service — the target state of the demo corpus."""
import hashlib

from pqcrypto.kem import ml_kem_768  # FIPS 203 (example import surface)


def generate_pq_keypair():
    return ml_kem_768.generate_keypair()


def long_lived_tag(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


HYBRID_TLS_GROUP = "X25519MLKEM768"
PQ_SIGNATURE = "ML-DSA-65"
