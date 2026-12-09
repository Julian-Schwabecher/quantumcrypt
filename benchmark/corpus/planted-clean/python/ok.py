"""Acceptable and PQC-ready call sites, plus negative controls."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
import jwt


def sha256():
    return hashes.SHA256()  # marker: neg-sha256


def hmac_jwt(payload, secret):
    return jwt.encode(payload, secret, algorithm="HS256")  # marker: neg-hs256


def aes256():
    return algorithms.AES(os.urandom(32))  # marker: py-aes256


def make_mlkem():
    return mlkem.generate(768)  # marker: py-mlkem


def make_mldsa(message, sk):
    return mldsa.sign(message, sk)  # marker: py-mldsa
