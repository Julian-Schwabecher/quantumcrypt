"""A test file. What it plants is counted and kept off the ticket list."""

from cryptography.hazmat.primitives.asymmetric import rsa


def test_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # marker: fixture-py-rsa
