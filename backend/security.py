<<<<<<< HEAD
import base64, hashlib, hmac, json, os, secrets
from pathlib import Path
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = Path(__file__).parent / "keys.json"
if not KEY_FILE.exists():
    KEY_FILE.write_text(json.dumps({k: secrets.token_hex(32) for k in ("enc", "mac", "jwt")}))
KEYS = {k: bytes.fromhex(v) for k, v in json.loads(KEY_FILE.read_text()).items()}

ph = PasswordHasher()

def encrypt(text: str) -> str:
    nonce = os.urandom(12)
    data = AESGCM(KEYS["enc"]).encrypt(nonce, text.encode(), None)
    return base64.b64encode(nonce + data).decode()

def decrypt(value: str) -> str:
    raw = base64.b64decode(value)
    return AESGCM(KEYS["enc"]).decrypt(raw[:12], raw[12:], None).decode()

def email_hash(email: str) -> str:
    return hmac.new(KEYS["mac"], email.strip().lower().encode(), hashlib.sha256).hexdigest()

def verify(password: str, stored: str) -> bool:
    try:
        return ph.verify(stored, password)
    except Exception:
=======
import base64, hashlib, hmac, json, os, secrets
from pathlib import Path
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = Path(__file__).parent / "keys.json"
if not KEY_FILE.exists():
    KEY_FILE.write_text(json.dumps({k: secrets.token_hex(32) for k in ("enc", "mac", "jwt")}))
KEYS = {k: bytes.fromhex(v) for k, v in json.loads(KEY_FILE.read_text()).items()}

ph = PasswordHasher()

def encrypt(text: str) -> str:
    nonce = os.urandom(12)
    data = AESGCM(KEYS["enc"]).encrypt(nonce, text.encode(), None)
    return base64.b64encode(nonce + data).decode()

def decrypt(value: str) -> str:
    raw = base64.b64decode(value)
    return AESGCM(KEYS["enc"]).decrypt(raw[:12], raw[12:], None).decode()

def email_hash(email: str) -> str:
    return hmac.new(KEYS["mac"], email.strip().lower().encode(), hashlib.sha256).hexdigest()

def verify(password: str, stored: str) -> bool:
    try:
        return ph.verify(stored, password)
    except Exception:
>>>>>>> origin/main
        return False