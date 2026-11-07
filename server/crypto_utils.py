import os
from cryptography.fernet import Fernet

_fernet = Fernet(os.environ["BANK_FERNET_KEY"].encode())


def encrypt(text: str) -> str:
    return _fernet.encrypt(text.encode()).decode()


def decrypt(token: str) -> str:
    return _fernet.decrypt(token.encode()).decode()