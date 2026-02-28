from flask import Flask, request, jsonify, session, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
import base64
import os

app = Flask(__name__)
app.secret_key = 'your-secret-key'

# Mock user database
users = {
    'alice': generate_password_hash('secret'),
    'bob': generate_password_hash('test123')
}

def require_auth(f):
    """Session-based authentication decorator"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated

def basic_auth(f):
    """Basic Auth decorator"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header or not auth_header.startswith('Basic '):
            return jsonify({'error': 'Basic authentication required'}), 401, {
                'WWW-Authenticate': 'Basic realm="Secure Area"'
            }
        
        try:
            credentials = base64.b64decode(auth_header[6:]).decode('utf-8')
            username, password = credentials.split(':', 1)
            
            if username in users and check_password_hash(users[username], password):
                request.user = username
                return f(*args, **kwargs)
            else:
                return jsonify({'error': 'Invalid credentials'}), 401, {
                    'WWW-Authenticate': 'Basic realm="Secure Area"'
                }
        except Exception:
            return jsonify({'error': 'Invalid authorization header'}), 401
    
    return decorated

@app.route('/')
def index():
    return send_from_directory('public', 'index.html')

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    if username not in users:
        return jsonify({'error': 'Invalid username or password'}), 401
    
    if check_password_hash(users[username], password):
        session['user'] = username
        return jsonify({'message': 'Login successful', 'user': username})
    else:
        return jsonify({'error': 'Invalid username or password'}), 401

@app.route('/logout', methods=['POST'])
def logout():
    session.pop('user', None)
    return jsonify({'message': 'Logout successful'})

@app.route('/profile')
@require_auth
def profile():
    return jsonify({
        'user': session['user'],
        'message': 'This is your profile page (protected by session)'
    })

@app.route('/basic-protected')
@basic_auth
def basic_protected():
    return jsonify({
        'user': request.user,
        'message': 'This is protected by Basic Auth'
    })

@app.route('/status')
def status():
    if 'user' in session:
        return jsonify({'authenticated': True, 'user': session['user']})
    else:
        return jsonify({'authenticated': False})

if __name__ == '__main__':
    print("Server running on http://localhost:3001")
    print("Test credentials:")
    print("  alice / secret")
    print("  bob / test123")
    app.run(debug=True, port=3001)