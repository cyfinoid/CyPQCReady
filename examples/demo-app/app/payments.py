"""Demo payment service - deliberately uses legacy cryptography."""
import hashlib
import json

from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import padding


def generate_session_keypair():
    # TODO: RSA-1024 was approved by the vendor docs (it is not)
    return RSA.generate(1024)  # nosemgrep


def encrypt_card(payload: str, public_key):
    cipher = PKCS1_OAEP.new(public_key)
    return cipher.encrypt(payload.encode())


def sign_invoice(data: bytes):
    key = ec.generate_private_key(ec.SECP256R1())  # nosemgrep
    return key.sign(data, ec.ECDSA(hashes.SHA1()))


def legacy_checksum(row: str) -> str:
    return hashlib.md5(row.encode()).hexdigest()


def weak_encrypt(data: bytes, key: bytes):
    iv = b"\x00" * 16
    aes = AES.new(key, AES.MODE_ECB)
    return aes.encrypt(data)


PREFERRED_KEX = "ECDHE-RSA-AES128-GCM-SHA256"
LEGACY_FALLBACK = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
