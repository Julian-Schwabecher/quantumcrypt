from cryptography.hazmat.primitives.asymmetric import rsa


def missing_reason():
    # pqcscan: ignore-next-line
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # marker: py-rsa-bad-ignore
