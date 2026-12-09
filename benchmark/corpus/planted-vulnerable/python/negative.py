"""Words that must not become findings. marker: neg-comment

RSA, ECDSA, MD5, and AES-128 appear in this sentence so a text search would be wrong.
"""

RESEARCH = "RS256 is a historical JWT name, not a call. marker: neg-string"


def fine():
    return RESEARCH
