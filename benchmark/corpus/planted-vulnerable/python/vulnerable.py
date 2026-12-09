"""Planted cryptography for the benchmark. Not a library."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import algorithms


def make_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # marker: py-rsa


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())  # marker: py-ec


def make_ed25519():
    return ed25519.Ed25519PrivateKey.generate()  # marker: py-ed25519


def make_x25519():
    return x25519.X25519PrivateKey.generate()  # marker: py-x25519


def make_dh():
    return dh.generate_parameters(generator=2, key_size=2048)  # marker: py-dh


def make_sha1():
    return hashes.SHA1()  # marker: py-sha1


def make_md5():
    return hashes.MD5()  # marker: py-md5


def make_aes128():
    return algorithms.AES(os.urandom(16))  # marker: py-aes128
