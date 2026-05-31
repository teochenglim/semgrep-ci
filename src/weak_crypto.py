import hashlib
import random


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # weak-crypto: MD5 for passwords


def generate_token() -> str:
    return str(random.random())                        # weak-crypto: random is not cryptographically secure
