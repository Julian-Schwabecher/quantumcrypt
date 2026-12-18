"""A nosemgrep comment does not hide a line. Only a pqcscan ignore with a reason does."""

from cryptography.hazmat.primitives.asymmetric import rsa


def hidden_from_semgrep():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # nosemgrep marker: nosem-py-rsa
