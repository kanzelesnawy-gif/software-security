import os
import sys
import time
import json
from unittest.mock import patch
from app import app, get_user_by_username, update_failed_attempts, validate_filename
from security import hash_password, verify_password
from database import init_db, get_db_connection

# Set up environment for testing
os.environ['SECRET_KEY'] = 'test_secret_key'
app.config['TESTING'] = True
app.config['MAX_FAILED_ATTEMPTS'] = 3
app.config['LOCKOUT_DURATION'] = 300 # 5 minutes

# Use a separate database for testing
DB_PATH_TEST = 'sfs_test.db'
# We must modify the global variable in the database module before calling init_db
import database
database.DB_PATH = DB_PATH_TEST
init_db()

def setup_test_user():
    """Ensures a clean test user exists."""
    username = 'testuser_sec'
    password = 'SecurePass123'
    
    with get_db_connection() as conn:
        # Clean up previous test user
        conn.execute("DELETE FROM users WHERE username = ?", (username,))
        conn.execute("DELETE FROM audit_log")
        
        # Create new test user
        password_hash = hash_password(password)
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash)
        )
        conn.commit()
    return username, password

def run_tests():
    print("--- Starting Security Module Tests ---")
    
    # --- Test 1: Password Hashing and Verification ---
    print("\n[TEST 1] Password Hashing and Verification (Argon2)")
    test_pass = "TestPassword123"
    hashed = hash_password(test_pass)
    
    assert verify_password(test_pass, hashed), "Verification failed for correct password."
    assert not verify_password("WrongPassword", hashed), "Verification succeeded for incorrect password."
    print("  PASS: Hashing and verification successful.")
    
    # --- Test 2: Input Validation Module (validate_filename) ---
    print("\n[TEST 2] Input Validation Module (validate_filename)")
    
    # Valid cases
    assert validate_filename("report_2025.pdf"), "FAIL: Valid filename rejected."
    assert validate_filename("a-b-c_1.txt"), "FAIL: Valid filename with dashes/underscores rejected."
    print("  PASS: Valid filenames accepted.")
    
    # Invalid cases (Path Traversal)
    assert not validate_filename("../etc/passwd"), "FAIL: Path traversal accepted."
    assert not validate_filename("file/name.txt"), "FAIL: Directory separator accepted."
    print("  PASS: Path traversal attempts rejected.")
    
    # Invalid cases (Length/Characters)
    assert not validate_filename("a"), "FAIL: Too short filename accepted."
    assert not validate_filename("file!.txt"), "FAIL: Invalid character accepted."
    print("  PASS: Invalid length/characters rejected.")
    
    # --- Test 3: Secure Login System (Lockout Logic) ---
    print("\n[TEST 3] Secure Login System (Lockout Logic)")
    username, password = setup_test_user()
    
    # Simulate failed attempts
    for i in range(1, app.config['MAX_FAILED_ATTEMPTS'] + 1):
        update_failed_attempts(username, False, source_ip='127.0.0.1')
        user = get_user_by_username(username)
        print(f"  Attempt {i}: Failed attempts = {user['failed_attempts']}, Locked = {user['is_locked']}")
        
    # Check for lockout
    user = get_user_by_username(username)
    assert user['is_locked'] == 1, "FAIL: Account did not lock after max failed attempts."
    print("  PASS: Account successfully locked.")
    
    # Check successful login resets attempts
    update_failed_attempts(username, True, source_ip='127.0.0.1')
    user = get_user_by_username(username)
    assert user['failed_attempts'] == 0 and user['is_locked'] == 0, "FAIL: Successful login did not reset attempts/lockout."
    print("  PASS: Successful login reset attempts and lockout status.")
    
    # --- Test 4: API Endpoint Security Headers (Simulated) ---
    print("\n[TEST 4] API Endpoint Security Headers (Simulated)")
    
    with app.test_client() as client:
        # Make a request to any endpoint
        response = client.get('/')
        
        # Check for headers (BNFSR2)
        assert 'Strict-Transport-Security' in response.headers, "FAIL: HSTS header missing."
        assert 'X-Frame-Options' in response.headers, "FAIL: X-Frame-Options header missing."
        assert 'X-Content-Type-Options' in response.headers, "FAIL: X-Content-Type-Options header missing."
        print("  PASS: Required security headers are present in the response.")
        
    # --- Test 5: Input Validation via API Endpoint ---
    print("\n[TEST 5] Input Validation via API Endpoint (Requires Login)")
    
    # 1. Login to get session token
    login_data = {'username': username, 'password': password}
    with app.test_client() as client:
        login_response = client.post('/login', json=login_data)
        login_json = login_response.get_json()
        session_token = login_json.get('session_token')
        
        # 2. Test valid filename
        valid_data = {'filename': 'secure_report_2025.docx'}
        valid_response = client.post('/file/check', json=valid_data, headers={'X-Session-Token': session_token})
        assert valid_response.status_code == 200, f"FAIL: Valid filename rejected with status {valid_response.status_code}"
        print("  PASS: Valid filename accepted by API.")
        
        # 3. Test invalid filename (Path Traversal)
        invalid_data = {'filename': '../etc/passwd'}
        invalid_response = client.post('/file/check', json=invalid_data, headers={'X-Session-Token': session_token})
        assert invalid_response.status_code == 400, f"FAIL: Path traversal accepted with status {invalid_response.status_code}"
        print("  PASS: Path traversal rejected by API.")
        
    print("\n--- All Tests Completed ---")

if __name__ == '__main__':
    run_tests()
    # Clean up test database
    os.remove(DB_PATH_TEST)
