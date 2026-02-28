"""
PKCE (Proof Key for Code Exchange) OAuth 2.0 Server
Enhanced security for public clients (mobile apps, SPAs) without client secrets.
RFC 7636 implementation.
"""

from flask import Flask, request, jsonify, render_template_string, redirect, session
import secrets
import time
import hashlib
import base64
from urllib.parse import urlencode, parse_qs
import json

app = Flask(__name__)
app.secret_key = 'pkce-server-secret'

# Public clients (no client secret required)
public_clients = {
    'spa-client': {
        'name': 'Single Page App',
        'redirect_uris': ['http://localhost:3005/callback'],
        'client_type': 'public'
    },
    'mobile-client': {
        'name': 'Mobile App',
        'redirect_uris': ['com.example.app://callback', 'http://localhost:3005/mobile-callback'],
        'client_type': 'public'
    }
}

users = {
    'alice': {'password': 'secret', 'email': 'alice@example.com'},
    'bob': {'password': 'test123', 'email': 'bob@example.com'}
}

# Storage for PKCE-enabled authorization codes
pkce_codes = {}  # code -> {client_id, user_id, redirect_uri, code_challenge, code_challenge_method, expires_at, scope}
access_tokens = {}

def verify_code_challenge(code_verifier, code_challenge, method):
    """Verify PKCE code challenge"""
    if method == 'plain':
        return code_verifier == code_challenge
    elif method == 'S256':
        # SHA256(code_verifier) base64url-encoded
        digest = hashlib.sha256(code_verifier.encode()).digest()
        computed_challenge = base64.urlsafe_b64encode(digest).decode().rstrip('=')
        return computed_challenge == code_challenge
    else:
        return False

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>PKCE OAuth Server - Login</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 400px; margin: 100px auto; padding: 20px; }
        .form-group { margin: 15px 0; }
        label { display: block; margin-bottom: 5px; }
        input { width: 100%; padding: 8px; border: 1px solid #ddd; border-radius: 3px; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 3px; margin: 5px 0; }
        .error { color: red; margin: 10px 0; }
        .info { background: #e7f3ff; padding: 15px; margin: 10px 0; border-radius: 3px; }
        .pkce-info { background: #fff3cd; padding: 10px; margin: 10px 0; border-radius: 3px; font-family: monospace; font-size: 12px; }
    </style>
</head>
<body>
    <h2>PKCE OAuth Authorization</h2>
    <div class="info">
        <strong>{{ client_name }}</strong> ({{ client_type }} client) is requesting access.
        <br><strong>Scope:</strong> {{ scope }}
    </div>
    
    {% if code_challenge %}
    <div class="pkce-info">
        <strong>PKCE Parameters:</strong><br>
        Code Challenge: {{ code_challenge[:20] }}...<br>
        Method: {{ code_challenge_method }}
    </div>
    {% endif %}
    
    {% if error %}
        <div class="error">{{ error }}</div>
    {% endif %}
    
    <form method="post">
        <div class="form-group">
            <label>Username:</label>
            <input type="text" name="username" value="alice" required>
        </div>
        <div class="form-group">
            <label>Password:</label>
            <input type="password" name="password" value="secret" required>
        </div>
        <button type="submit" name="action" value="authorize">Authorize</button>
        <button type="submit" name="action" value="deny">Deny</button>
    </form>
    
    <div style="margin-top: 20px; font-size: 12px; color: #666;">
        Test credentials: alice/secret or bob/test123
    </div>
</body>
</html>
'''

@app.route('/authorize')
def authorize():
    """PKCE-enabled OAuth 2.0 Authorization Endpoint"""
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    response_type = request.args.get('response_type', 'code')
    scope = request.args.get('scope', 'read')
    state = request.args.get('state', '')
    
    # PKCE parameters
    code_challenge = request.args.get('code_challenge')
    code_challenge_method = request.args.get('code_challenge_method', 'plain')
    
    # Validate client
    if client_id not in public_clients:
        return jsonify({'error': 'invalid_client'}), 400
    
    client = public_clients[client_id]
    
    # Validate redirect URI
    if redirect_uri not in client['redirect_uris']:
        return jsonify({'error': 'invalid_redirect_uri'}), 400
    
    # For public clients, PKCE is required
    if not code_challenge:
        return redirect(f"{redirect_uri}?error=invalid_request&error_description=code_challenge_required&state={state}")
    
    # Validate PKCE method
    if code_challenge_method not in ['plain', 'S256']:
        return redirect(f"{redirect_uri}?error=invalid_request&error_description=invalid_code_challenge_method&state={state}")
    
    if response_type != 'code':
        return redirect(f"{redirect_uri}?error=unsupported_response_type&state={state}")
    
    # Store authorization request
    session['auth_request'] = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'scope': scope,
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': code_challenge_method
    }
    
    return render_template_string(LOGIN_TEMPLATE,
                                client_name=client['name'],
                                client_type=client['client_type'],
                                scope=scope,
                                code_challenge=code_challenge,
                                code_challenge_method=code_challenge_method)

@app.route('/authorize', methods=['POST'])
def authorize_post():
    """Handle PKCE authorization"""
    action = request.form.get('action')
    username = request.form.get('username')
    password = request.form.get('password')
    
    auth_request = session.get('auth_request')
    if not auth_request:
        return jsonify({'error': 'invalid_request'}), 400
    
    if action == 'deny':
        return redirect(f"{auth_request['redirect_uri']}?error=access_denied&state={auth_request['state']}")
    
    # Validate credentials
    if username not in users or users[username]['password'] != password:
        client = public_clients[auth_request['client_id']]
        return render_template_string(LOGIN_TEMPLATE,
                                    client_name=client['name'],
                                    client_type=client['client_type'],
                                    scope=auth_request['scope'],
                                    code_challenge=auth_request['code_challenge'],
                                    code_challenge_method=auth_request['code_challenge_method'],
                                    error='Invalid credentials')
    
    # Generate authorization code
    code = secrets.token_urlsafe(32)
    pkce_codes[code] = {
        'client_id': auth_request['client_id'],
        'user_id': username,
        'redirect_uri': auth_request['redirect_uri'],
        'scope': auth_request['scope'],
        'code_challenge': auth_request['code_challenge'],
        'code_challenge_method': auth_request['code_challenge_method'],
        'expires_at': time.time() + 600  # 10 minutes
    }
    
    session.pop('auth_request', None)
    
    # Redirect with authorization code
    params = {'code': code, 'state': auth_request['state']}
    return redirect(f"{auth_request['redirect_uri']}?{urlencode(params)}")

@app.route('/token', methods=['POST'])
def token():
    """PKCE Token Endpoint - validates code verifier"""
    grant_type = request.form.get('grant_type')
    
    if grant_type != 'authorization_code':
        return jsonify({'error': 'unsupported_grant_type'}), 400
    
    code = request.form.get('code')
    client_id = request.form.get('client_id')
    redirect_uri = request.form.get('redirect_uri')
    code_verifier = request.form.get('code_verifier')  # PKCE parameter
    
    # Validate client (public clients don't have client_secret)
    if client_id not in public_clients:
        return jsonify({'error': 'invalid_client'}), 401
    
    # Validate authorization code
    if code not in pkce_codes:
        return jsonify({'error': 'invalid_grant'}), 400
    
    code_data = pkce_codes[code]
    
    # Check expiration and basic validation
    if (time.time() > code_data['expires_at'] or 
        code_data['client_id'] != client_id or 
        code_data['redirect_uri'] != redirect_uri):
        pkce_codes.pop(code, None)
        return jsonify({'error': 'invalid_grant'}), 400
    
    # PKCE verification - validate code_verifier
    if not code_verifier:
        return jsonify({'error': 'invalid_request', 'error_description': 'code_verifier required'}), 400
    
    if not verify_code_challenge(code_verifier, code_data['code_challenge'], code_data['code_challenge_method']):
        pkce_codes.pop(code, None)
        return jsonify({'error': 'invalid_grant', 'error_description': 'code_verifier validation failed'}), 400
    
    # Generate access token
    access_token = secrets.token_urlsafe(32)
    access_tokens[access_token] = {
        'client_id': client_id,
        'user_id': code_data['user_id'],
        'scope': code_data['scope'],
        'expires_at': time.time() + 3600
    }
    
    # Delete used authorization code
    del pkce_codes[code]
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
        'scope': code_data['scope']
    })

@app.route('/userinfo')
def userinfo():
    """Protected resource endpoint"""
    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'invalid_token'}), 401
    
    token = auth_header[7:]
    
    if token not in access_tokens:
        return jsonify({'error': 'invalid_token'}), 401
    
    token_data = access_tokens[token]
    
    if time.time() > token_data['expires_at']:
        del access_tokens[token]
        return jsonify({'error': 'invalid_token'}), 401
    
    user = users[token_data['user_id']]
    
    return jsonify({
        'sub': token_data['user_id'],
        'email': user['email'],
        'scope': token_data['scope'],
        'client_id': token_data['client_id']
    })

@app.route('/pkce-demo')
def pkce_demo():
    """Demo page explaining PKCE flow"""
    return render_template_string('''
<!DOCTYPE html>
<html>
<head>
    <title>PKCE Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .code { background: #f8f9fa; padding: 10px; border-radius: 3px; font-family: monospace; }
        .step { background: #e7f3ff; padding: 10px; margin: 10px 0; border-radius: 3px; }
    </style>
</head>
<body>
    <h1>PKCE (Proof Key for Code Exchange) Demo</h1>
    
    <div class="section">
        <h2>What is PKCE?</h2>
        <p>PKCE (RFC 7636) enhances OAuth 2.0 security for public clients that cannot securely store client secrets.</p>
        
        <h3>Without PKCE (Vulnerable):</h3>
        <div class="step">Mobile app → Authorization server → Redirect with code → Attacker can intercept code</div>
        
        <h3>With PKCE (Secure):</h3>
        <div class="step">
            1. App generates code_verifier (random string)<br>
            2. App creates code_challenge = SHA256(code_verifier)<br>
            3. App sends code_challenge to auth server<br>
            4. Auth server stores code_challenge with authorization code<br>
            5. App exchanges code + code_verifier for tokens<br>
            6. Server verifies SHA256(code_verifier) == stored code_challenge
        </div>
    </div>
    
    <div class="section">
        <h2>PKCE Parameters</h2>
        <ul>
            <li><strong>code_verifier:</strong> 43-128 character random string</li>
            <li><strong>code_challenge:</strong> SHA256(code_verifier) base64url-encoded</li>
            <li><strong>code_challenge_method:</strong> "S256" (recommended) or "plain"</li>
        </ul>
    </div>
    
    <div class="section">
        <h2>Example PKCE Flow</h2>
        <div class="code">
// 1. Generate code verifier
code_verifier = base64url(crypto.randomBytes(32))

// 2. Create code challenge  
code_challenge = base64url(sha256(code_verifier))

// 3. Authorization request
GET /authorize?
  client_id=spa-client&
  redirect_uri=...&
  response_type=code&
  code_challenge=[challenge]&
  code_challenge_method=S256

// 4. Token exchange
POST /token
  grant_type=authorization_code&
  code=[auth_code]&
  client_id=spa-client&
  code_verifier=[original_verifier]
        </div>
    </div>
    
    <p><a href="/debug">View Server State</a></p>
</body>
</html>
    ''')

@app.route('/debug')
def debug():
    """Debug endpoint"""
    return jsonify({
        'public_clients': list(public_clients.keys()),
        'active_codes': len(pkce_codes),
        'active_tokens': len(access_tokens),
        'pkce_methods_supported': ['plain', 'S256'],
        'users': list(users.keys())
    })

if __name__ == '__main__':
    print("PKCE OAuth 2.0 Server running on http://localhost:3000")
    print("Demo page: http://localhost:3000/pkce-demo")
    print("Public clients: spa-client, mobile-client")
    app.run(debug=True, port=3000)