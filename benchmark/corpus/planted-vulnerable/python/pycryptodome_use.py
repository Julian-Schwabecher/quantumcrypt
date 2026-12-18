"""Planted PyCryptodome and liboqs calls. Not a library."""

import oqs
from Crypto.Cipher import ARC4, DES3, PKCS1_OAEP
from Crypto.PublicKey import DSA, ECC, RSA


def keys():
    RSA.generate(3072)  # marker: py-pcd-rsa
    ECC.generate(curve="P-384")  # marker: py-pcd-ecc
    DSA.generate(2048)  # marker: py-pcd-dsa


def ciphers(key, public_key):
    PKCS1_OAEP.new(public_key)  # marker: py-pcd-oaep
    DES3.new(key, DES3.MODE_CBC)  # marker: py-pcd-3des
    ARC4.new(key)  # marker: py-pcd-arc4


def post_quantum():
    oqs.KeyEncapsulation("ML-KEM-768")  # marker: py-oqs-kem
    oqs.Signature("Dilithium3")  # marker: py-oqs-sig
