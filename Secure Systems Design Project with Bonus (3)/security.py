from passlib.context import CryptContext

# --- Password Hashing ---
# Using Argon2 for secure password storage
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

def hash_password(password: str) -> str:
    """Hashes a password using Argon2."""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against a hash."""
    return pwd_context.verify(plain_password, hashed_password)

# --- Simple Session Management ---
# In a real system, this would be a secure, server-side session store (e.g., Redis)
# For this prototype, we use a simple in-memory dictionary.
SESSIONS = {}

def create_session(user_id: int) -> str:
    """Creates a simple session token."""
    import os
    token = os.urandom(16).hex()
    SESSIONS[token] = user_id
    return token

def get_user_id_from_session(token: str) -> int | None:
    """Retrieves user ID from a session token."""
    return SESSIONS.get(token)

def invalidate_session(token: str):
    """Invalidates a session token."""
    if token in SESSIONS:
        del SESSIONS[token]
