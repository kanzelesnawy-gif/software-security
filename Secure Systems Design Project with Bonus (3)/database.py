import sqlite3
from contextlib import contextmanager

DB_PATH = 'sfs_prototype.db'

@contextmanager
def get_db_connection():
    """Context manager for SQLite database connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    """Initializes the database with necessary tables."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Users table: stores user credentials and lockout status
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                failed_attempts INTEGER DEFAULT 0,
                is_locked INTEGER DEFAULT 0
            );
        """)
        
        # Audit Log table (for login attempts)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                source_ip TEXT
            );
        """)
        
        conn.commit()

if __name__ == '__main__':
    init_db()
    print("Database initialized successfully.")
