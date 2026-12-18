"""Planted JWT algorithm literals. Not a library."""

import hashlib
import ssl

import jwt


def issue(payload, key):
    return jwt.encode(payload, key, algorithm="PS384")  # marker: py-jwt-ps384


def issue_ec(payload, key):
    return jwt.encode(payload, key, algorithm="ES256")  # marker: py-jwt-es256


def verify(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])  # marker: py-jwt-rs256


def verify_okp(token, key):
    return jwt.decode(token, key, algorithms=["HS256", "EdDSA"])  # marker: py-jwt-eddsa


def digests(data):
    hashlib.sha1(data)  # marker: py-hashlib-sha1
    hashlib.new("md5", data)  # marker: py-hashlib-md5


def old_tls():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # marker: py-tls10


def old_tls_floor(context):
    context.minimum_version = ssl.TLSVersion.TLSv1_1  # marker: py-tls11
