"""More planted key generation. Not a library."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, padding, rsa, x448
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import algorithms


def rsa_positional(backend):
    return rsa.generate_private_key(65537, 4096, backend)  # marker: py-rsa-positional


def ec_unnamed(curve):
    return ec.generate_private_key(curve)  # marker: py-ec-unnamed


def exchange(private_key, peer):
    return private_key.exchange(ec.ECDH(), peer)  # marker: py-ecdh


def load_ed25519(raw):
    return Ed25519PrivateKey.from_private_bytes(raw)  # marker: py-ed25519-load


def make_ed448():
    return ed448.Ed448PrivateKey.generate()  # marker: py-ed448


def make_x448():
    return x448.X448PrivateKey.generate()  # marker: py-x448


def dh_default(parameters):
    return dh.generate_parameters(2, 3072)  # marker: py-dh-positional


def make_dsa():
    return dsa.generate_private_key(key_size=2048)  # marker: py-dsa


def make_dsa_parameters(size):
    return dsa.generate_parameters(size)  # marker: py-dsa-parameters


def wrap(public_key, secret):
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)  # marker: py-oaep
    return public_key.encrypt(secret, oaep)


def sign_pkcs1(private_key, message):
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())  # marker: py-pkcs1


def sign_pss(private_key, message):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)  # marker: py-pss
    return private_key.sign(message, pss, hashes.SHA256())


def sign_ecdsa(private_key, message):
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))  # marker: py-ecdsa


def old_ciphers(key):
    algorithms.TripleDES(key)  # marker: py-3des
    algorithms.ARC4(key)  # marker: py-arc4
    return algorithms.AES(key)  # marker: py-aes-unknown
