"""Synthetic source for offline Python scanner verification."""

from hashlib import md5 as legacy_digest
from hashlib import sha256 as observed_digest


def digest_example(value):
    return observed_digest(value)


def shadow_example(observed_digest, value):
    return observed_digest(value)
