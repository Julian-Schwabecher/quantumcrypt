from cryptography.hazmat.primitives.asymmetric import rsa


def ignored():
    # pqcscan: ignore-next-line reason="planted test vector"
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # marker: py-rsa-ignored
