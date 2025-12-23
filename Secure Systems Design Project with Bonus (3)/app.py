import os
import json
import time
from flask import Flask, request, jsonify, g
from dotenv import load_dotenv
from database import init_db, get_db_connection
from security import hash_password, verify_password, create_session, get_user_id_from_session, invalidate_session
from functools import wraps

# Load environment variables
load_dotenv()

# --- Configuration ---
app = Flask(__name__)

# Security Headers (Simple API Endpoint with Security Headers)
@app.after_request
def add_security_headers(response):
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    return response

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'default_insecure_key_change_me')
app.config['MAX_FAILED_ATTEMPTS'] = 3
app.config['LOCKOUT_DURATION'] = 300 # 5 minutes in seconds

# --- Utility Functions ---

def log_event(username, event_type, status, source_ip=None):
    """Logs a security-relevant event to the audit_log table."""
    with get_db_connection() as conn:
        conn.execute(
            "INSERT INTO audit_log (username, event_type, status, source_ip) VALUES (?, ?, ?, ?)",
            (username, event_type, status, source_ip)
        )
        conn.commit()

def validate_filename(filename):
    """Simple input validation for filenames (Input Validation Module)."""
    if not isinstance(filename, str) or len(filename) < 3 or len(filename) > 50:
        return False
    # Whitelist check: allow only alphanumeric, dashes, underscores, and a single dot
    if not all(c.isalnum() or c in ('-', '_', '.') for c in filename):
        return False
    # Prevent path traversal
    if '..' in filename or '/' in filename or '\\' in filename:
        return False
    return True

def get_user_by_username(username):
    with get_db_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(user) if user else None

def update_failed_attempts(username, success, source_ip=None):
    """Updates failed login attempts and handles lockout logic."""
    user = get_user_by_username(username)
    if not user:
        return

    with get_db_connection() as conn:
        if success:
            # Reset attempts on successful login
            conn.execute("UPDATE users SET failed_attempts = 0, is_locked = 0 WHERE username = ?", (username,))
        else:
            new_attempts = user['failed_attempts'] + 1
            is_locked = 0
            
            if new_attempts >= app.config['MAX_FAILED_ATTEMPTS']:
                is_locked = 1
                log_event(username, 'AUTH_LOCKOUT', 'SUCCESS', source_ip=source_ip)
            
            conn.execute(
                "UPDATE users SET failed_attempts = ?, is_locked = ? WHERE username = ?",
                (new_attempts, is_locked, username)
            )
        conn.commit()

def session_required(f):
    """Decorator for session-based authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_token = request.headers.get('X-Session-Token')
        user_id = get_user_id_from_session(session_token)
        
        if not user_id:
            return jsonify({'error': 'Authentication required'}), 401
            
        with get_db_connection() as conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user:
                return jsonify({'error': 'User not found'}), 401
            g.current_user = dict(user)
            
        return f(*args, **kwargs)
    return decorated_function

# --- Secure Login System (Hashing + Lockout) ---

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({"error": "Missing username or password"}), 400

    if get_user_by_username(username):
        return jsonify({"error": "User already exists"}), 409

    # Secure Password Hashing (Argon2)
    password_hash = hash_password(password)
    
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
            conn.commit()
            log_event(username, 'AUTH_REGISTER', 'SUCCESS', source_ip=request.remote_addr)
        return jsonify({"message": "User registered successfully"}), 201
    except Exception as e:
        log_event(username, 'AUTH_REGISTER', 'ERROR', source_ip=request.remote_addr)
        return jsonify({"error": "Registration failed"}), 500

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    user = get_user_by_username(username)
    
    if not user:
        # Generic response to prevent user enumeration
        log_event(username, 'AUTH_LOGIN', 'FAILURE', source_ip=request.remote_addr)
        return jsonify({"error": "Invalid credentials"}), 401

    # Check for lockout
    if user['is_locked']:
        log_event(username, 'AUTH_LOGIN', 'FAILURE', source_ip=request.remote_addr)
        return jsonify({"error": "Account is locked. Try again in 5 minutes."}), 403

    if verify_password(password, user['password_hash']):
        # Successful login
        update_failed_attempts(username, True, source_ip=request.remote_addr)
        session_token = create_session(user['id'])
        log_event(username, 'AUTH_LOGIN', 'SUCCESS', source_ip=request.remote_addr)
        return jsonify({"message": "Login successful", "session_token": session_token}), 200
    else:
        # Failed login
        update_failed_attempts(username, False, source_ip=request.remote_addr)
        log_event(username, 'AUTH_LOGIN', 'FAILURE', source_ip=request.remote_addr)
        
        # Check if this attempt caused a lockout
        updated_user = get_user_by_username(username)
        if updated_user and updated_user['is_locked']:
            return jsonify({"error": "Invalid credentials. Account is now locked."}), 403
        
        return jsonify({"error": "Invalid credentials"}), 401

@app.route('/logout', methods=['POST'])
@session_required
def logout():
    session_token = request.headers.get('X-Session-Token')
    invalidate_session(session_token)
    log_event(g.current_user['username'], 'AUTH_LOGOUT', 'SUCCESS', source_ip=request.remote_addr)
    return jsonify({"message": "Logout successful"}), 200

# --- Simple API Endpoint with Input Validation ---

@app.route('/file/check', methods=['POST'])
@session_required
def check_file_name():
    data = request.get_json()
    filename = data.get('filename')
    
    if not filename:
        return jsonify({"error": "Missing filename"}), 400
        
    if validate_filename(filename):
        return jsonify({
            "message": "Filename is valid",
            "filename": filename,
            "user": g.current_user['username']
        }), 200
    else:
        return jsonify({
            "error": "Invalid filename. Filenames must be 3-50 characters, alphanumeric, and cannot contain path traversal characters."
        }), 400

# --- Initialization ---
if __name__ == '__main__':
    init_db()
    # Create a default user for testing
    with get_db_connection() as conn:
        if not conn.execute("SELECT * FROM users WHERE username = 'testuser'").fetchone():
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ('testuser', hash_password('SecurePass123'))
            )
            conn.commit()
            print("Default user 'testuser' created with password 'SecurePass123'")
            
    app.run(debug=True, port=5000)
