import os
import re
import sqlite3
from flask import Flask, render_template_string, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt

app = Flask(__name__)
# Replace with an environment variable in production (e.g., os.environ.get('SECRET_KEY'))
app.secret_key = 'super-secret-session-token-key' 
bcrypt = Bcrypt(app)

DB_FILE = "users.db"

def init_db():
    """Initializes the database schema cleanly using standard connection contexts."""
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        conn.commit()

# --- INPUT VALIDATION FUNCTIONS ---

def is_valid_username(username):
    """Ensures the username is alphanumeric and 3-20 characters long."""
    return bool(re.match(r"^[a-zA-Z0-9_]{3,20}$", username))

def is_valid_email(email):
    """Enforces standard email structural integrity formatting."""
    email_regex = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(email_regex, email))

def is_strong_password(password):
    """Enforces a secure length policy constraint for modern storage standards."""
    # Length matters more than complexity for slow hashes like Bcrypt
    return len(password) >= 12

# --- HTML TEMPLATES ---

HTML_LAYOUT = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; }
        .container { max-width: 400px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        input[type="text"], input[type="email"], input[type="password"] { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; }
        input[type="submit"] { width: 100%; background: #007BFF; color: white; padding: 10px; border: none; border-radius: 4px; cursor: pointer; }
        .flash { color: red; margin-bottom: 15px; font-size: 14px; }
        .success { color: green; }
    </style>
</head>
<body>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
          {% if messages %}
            {% for category, message in messages %}
              <div class="flash {{ category }}">{{ message }}</div>
            {% endfor %}
          {% endif %}
        {% endwith %}
        {{ content | safe }}
    </div>
</body>
</html>
"""

# --- ROUTES ---

@app.route('/')
def home():
    if 'user_id' in session:
        content = f"<h2>Welcome, {session['username']}!</h2><p><a href='/logout'>Logout</a></p>"
        return render_template_string(HTML_LAYOUT, title="Dashboard", content=content)
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # 1. Server-Side Input Validation
        if not is_valid_username(username):
            flash("Username must be 3-20 characters and alphanumeric/underscores.", "error")
            return redirect(url_for('register'))
        
        if not is_valid_email(email):
            flash("Please enter a valid email address.", "error")
            return redirect(url_for('register'))

        if not is_strong_password(password):
            flash("Password must be at least 12 characters long.", "error")
            return redirect(url_for('register'))

        # 2. Secure Password Storage via Slow Cryptographic Hashing
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # 3. Parameterized Query execution mitigates SQL Injection risks entirely
        try:
            with sqlite3.connect(DB_FILE) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, hashed_password)
                )
                conn.commit()
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            # Generalize errors to prevent account enumeration vulnerabilities
            flash("Username or Email already registered.", "error")
            return redirect(url_for('register'))

    content = """
    <h2>Register</h2>
    <form method="post">
        <label>Username</label><input type="text" name="username" required>
        <label>Email</label><input type="email" name="email" required>
        <label>Password (Min 12 characters)</label><input type="password" name="password" required>
        <input type="submit" value="Sign Up">
    </form>
    <p>Already have an account? <a href="/login">Login here</a></p>
    """
    return render_template_string(HTML_LAYOUT, title="Register", content=content)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username_or_email = request.form.get('identifier', '').strip()
        password = request.form.get('password', '')

        # Parameterized query protects database data segmentation boundaries
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ? OR email = ?",
                (username_or_email, username_or_email)
            )
            user = cursor.fetchone()

        # 4. Cryptographic Validation verification mapping
        if user and bcrypt.check_password_hash(user[2], password):
            # Session assignment initiates protected environment access state
            session['user_id'] = user[0]
            session['username'] = user[1]
            return redirect(url_for('home'))
        else:
            # Generic response blocks user harvesting across endpoints
            flash("Invalid credentials supplied.", "error")
            return redirect(url_for('login'))

    content = """
    <h2>Login</h2>
    <form method="post">
        <label>Username or Email</label><input type="text" name="identifier" required>
        <label>Password</label><input type="password" name="password" required>
        <input type="submit" value="Login">
    </form>
    <p>New user? <a href="/register">Register here</a></p>
    """
    return render_template_string(HTML_LAYOUT, title="Login", content=content)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    # Debug mode is for local execution environments only; turn off in production
    app.run(debug=True)
