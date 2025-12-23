# Secure Systems Design Prototype (Flask API)

This project is a prototype of a secure web application backend built with Flask, demonstrating several key principles of secure systems design. It includes a robust authentication system with modern password hashing, account lockout, security headers, and input validation to mitigate common web vulnerabilities.

## Features

The prototype implements the following secure design principles and features:

| Feature | Implementation Details | Security Principle |
| :--- | :--- | :--- |
| **Secure Authentication** | User registration and login endpoints using JSON payloads. | Authentication & Authorization |
| **Modern Password Hashing** | Passwords are hashed and verified using the **Argon2** algorithm via the `passlib` library. | Cryptographic Controls |
| **Account Lockout** | Implements a mechanism to lock an account after **3 failed login attempts** to prevent brute-force attacks. | Rate Limiting & Brute-Force Protection |
| **Security Headers** | The application automatically adds essential security headers to all responses, including `Strict-Transport-Security` (HSTS), `X-Content-Type-Options` (`nosniff`), and `X-Frame-Options` (`DENY`). | Defense in Depth & Secure Configuration |
| **Audit Logging** | Security-relevant events (registration, login success/failure, lockout) are logged to an `audit_log` table in the database. | Monitoring & Logging |
| **Input Validation** | A dedicated function (`validate_filename`) is used to strictly validate user-provided filenames, preventing **Path Traversal** attacks. | Input Validation & Sanitization |
| **Unit Testing** | A separate test file (`test_security.py`) is provided to verify the core security logic, including hashing, lockout, and input validation. | Quality Assurance & Testing |

## Project Structure

The project is organized into the following files:

```
.
├── app.py              # Main Flask application with API endpoints and security logic.
├── database.py         # Handles SQLite database connection and table initialization.
├── security.py         # Core security functions: Argon2 hashing and in-memory session management.
├── test_security.py    # Unit tests for the security features.
└── requirements.txt    # Python dependencies.
```

## Prerequisites

To run this project, you need:

*   Python 3.x
*   The required Python packages listed in `requirements.txt`.

## Installation and Setup

1.  **Install Dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

2.  **Run the Application:**
    The application will automatically initialize the SQLite database (`sfs_prototype.db`) and create a default test user.
    ```bash
    python app.py
    ```
    The server will start on `http://127.0.0.1:5000`.

### Default Test User

For immediate testing, a default user is created upon first run:

| Field | Value |
| :--- | :--- |
| **Username** | `testuser` |
| **Password** | `SecurePass123` |

## API Endpoints

The application exposes the following JSON-based API endpoints:

| Method | Endpoint | Description | Authentication |
| :--- | :--- | :--- | :--- |
| `POST` | `/register` | Creates a new user account. | None |
| `POST` | `/login` | Authenticates a user and returns a `session_token`. | None |
| `POST` | `/logout` | Invalidates the current session token. | Required |
| `POST` | `/file/check` | Validates a filename against security rules (e.g., path traversal). | Required |

### Authentication

Authenticated endpoints require a session token to be passed in the request header:

*   **Header Name:** `X-Session-Token`
*   **Header Value:** `[session_token_from_login]`

## Running Tests

The project includes a set of unit tests to verify the security logic.

1.  **Execute the Test File:**
    ```bash
    python test_security.py
    ```

2.  **Test Output:**
    The script will print the results of the tests, including verification of password hashing, input validation, and the account lockout mechanism. It uses a separate test database (`sfs_test.db`) which is cleaned up after execution.
    
    *Note: The test file temporarily modifies the `database.DB_PATH` variable to ensure tests run against a dedicated test database.*