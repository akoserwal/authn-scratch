"""
OAuth 2.0 Authorization Server
Implements a simplified OAuth 2.0 authorization server for learning purposes.
"""

from flask import Flask, request, jsonify, render_template_string, redirect, session
import secrets
import time
from urllib.parse import urlencode, parse_qs
import json

app = Flask(__name__)
app.secret_key = 'auth-server-secret'

# In-memory storage (use proper database in production)
clients = {
    'demo-client': {
        'client_secret': 'demo-secret',
        'redirect_uris': ['http://localhost:3002/callback'],
        'name': 'Demo Application'
    }
}

users = {
    'alice': {'password': 'secret', 'email': 'alice@example.com'},
    'bob': {'password': 'test123', 'email': 'bob@example.com'}
}

# Storage for authorization codes and tokens
auth_codes = {}  # code -> {client_id, user_id, redirect_uri, expires_at, scope}
access_tokens = {}  # token -> {client_id, user_id, expires_at, scope}

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>OAuth Authorization Server - Login</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 400px; margin: 100px auto; padding: 20px; }
        .form-group { margin: 15px 0; }
        label { display: block; margin-bottom: 5px; }
        input { width: 100%; padding: 8px; border: 1px solid #ddd; border-radius: 3px; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 3px; }
        .error { color: red; margin: 10px 0; }
        .info { background: #e7f3ff; padding: 10px; margin: 10px 0; border-radius: 3px; }
    </style>
</head>
<body>
    <h2>OAuth Authorization Server</h2>
    <div class="info">
        <strong>{{ client_name }}</strong> is requesting access to your account.
        <br><strong>Requested scope:</strong> {{ scope }}
    </div>
    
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
        <button type="submit" name="action" value="login">Login & Authorize</button>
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
    """OAuth 2.0 Authorization Endpoint"""
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    response_type = request.args.get('response_type', 'code')
    scope = request.args.get('scope', 'read')
    state = request.args.get('state', '')
    
    # Validate client
    if client_id not in clients:
        return jsonify({'error': 'invalid_client'}), 400
    
    client = clients[client_id]
    
    # Validate redirect URI
    if redirect_uri not in client['redirect_uris']:
        return jsonify({'error': 'invalid_redirect_uri'}), 400
    
    # Only support authorization code flow for now
    if response_type != 'code':
        return redirect(f"{redirect_uri}?error=unsupported_response_type&state={state}")
    
    # Store authorization request in session
    session['auth_request'] = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'scope': scope,
        'state': state
    }
    
    return render_template_string(LOGIN_TEMPLATE, 
                                client_name=client['name'], 
                                scope=scope)

@app.route('/authorize', methods=['POST'])
def authorize_post():
    """Handle login and authorization"""
    action = request.form.get('action')
    username = request.form.get('username')
    password = request.form.get('password')
    
    auth_request = session.get('auth_request')
    if not auth_request:
        return jsonify({'error': 'invalid_request'}), 400
    
    if action == 'deny':
        return redirect(f"{auth_request['redirect_uri']}?error=access_denied&state={auth_request['state']}")
    
    # Validate user credentials
    if username not in users or users[username]['password'] != password:
        return render_template_string(LOGIN_TEMPLATE,
                                    client_name=clients[auth_request['client_id']]['name'],
                                    scope=auth_request['scope'],
                                    error='Invalid username or password')
    
    # Generate authorization code
    code = secrets.token_urlsafe(32)
    auth_codes[code] = {
        'client_id': auth_request['client_id'],
        'user_id': username,
        'redirect_uri': auth_request['redirect_uri'],
        'scope': auth_request['scope'],
        'expires_at': time.time() + 600  # 10 minutes
    }
    
    # Clear session
    session.pop('auth_request', None)
    
    # Redirect back to client with authorization code
    params = {'code': code, 'state': auth_request['state']}
    return redirect(f"{auth_request['redirect_uri']}?{urlencode(params)}")

@app.route('/token', methods=['POST'])
def token():
    """OAuth 2.0 Token Endpoint"""
    grant_type = request.form.get('grant_type')
    
    if grant_type != 'authorization_code':
        return jsonify({'error': 'unsupported_grant_type'}), 400
    
    code = request.form.get('code')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    redirect_uri = request.form.get('redirect_uri')
    
    # Validate client
    if client_id not in clients or clients[client_id]['client_secret'] != client_secret:
        return jsonify({'error': 'invalid_client'}), 401
    
    # Validate authorization code
    if code not in auth_codes:
        return jsonify({'error': 'invalid_grant'}), 400
    
    code_data = auth_codes[code]
    
    # Check if code is expired
    if time.time() > code_data['expires_at']:
        del auth_codes[code]
        return jsonify({'error': 'invalid_grant'}), 400
    
    # Validate that client_id and redirect_uri match
    if (code_data['client_id'] != client_id or 
        code_data['redirect_uri'] != redirect_uri):
        return jsonify({'error': 'invalid_grant'}), 400
    
    # Generate access token
    access_token = secrets.token_urlsafe(32)
    access_tokens[access_token] = {
        'client_id': client_id,
        'user_id': code_data['user_id'],
        'scope': code_data['scope'],
        'expires_at': time.time() + 3600  # 1 hour
    }
    
    # Delete used authorization code
    del auth_codes[code]
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
        'scope': code_data['scope']
    })

@app.route('/userinfo')
def userinfo():
    """OAuth 2.0 UserInfo Endpoint"""
    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'invalid_token'}), 401
    
    token = auth_header[7:]  # Remove 'Bearer ' prefix
    
    if token not in access_tokens:
        return jsonify({'error': 'invalid_token'}), 401
    
    token_data = access_tokens[token]
    
    # Check if token is expired
    if time.time() > token_data['expires_at']:
        del access_tokens[token]
        return jsonify({'error': 'invalid_token'}), 401
    
    user = users[token_data['user_id']]
    
    return jsonify({
        'sub': token_data['user_id'],
        'email': user['email'],
        'scope': token_data['scope']
    })

@app.route('/introspect', methods=['POST'])
def introspect():
    """Token Introspection Endpoint (RFC 7662)"""
    token = request.form.get('token')
    
    if not token or token not in access_tokens:
        return jsonify({'active': False})
    
    token_data = access_tokens[token]
    
    # Check if token is expired
    if time.time() > token_data['expires_at']:
        del access_tokens[token]
        return jsonify({'active': False})
    
    return jsonify({
        'active': True,
        'client_id': token_data['client_id'],
        'username': token_data['user_id'],
        'scope': token_data['scope'],
        'exp': int(token_data['expires_at'])
    })

@app.route('/.well-known/oauth-authorization-server')
def oauth_metadata():
    """OAuth 2.0 Authorization Server Metadata (RFC 8414)"""
    base_url = request.host_url.rstrip('/')
    
    return jsonify({
        'issuer': base_url,
        'authorization_endpoint': f'{base_url}/authorize',
        'token_endpoint': f'{base_url}/token',
        'userinfo_endpoint': f'{base_url}/userinfo',
        'introspection_endpoint': f'{base_url}/introspect',
        'response_types_supported': ['code'],
        'grant_types_supported': ['authorization_code'],
        'token_endpoint_auth_methods_supported': ['client_secret_post'],
        'scopes_supported': ['read', 'write', 'profile']
    })

@app.route('/debug')
def debug():
    """Debug endpoint to view server state"""
    return jsonify({
        'clients': list(clients.keys()),
        'active_codes': len(auth_codes),
        'active_tokens': len(access_tokens),
        'users': list(users.keys())
    })

if __name__ == '__main__':
    print("OAuth 2.0 Authorization Server running on http://localhost:3000")
    print("Authorization endpoint: http://localhost:3000/authorize")
    print("Token endpoint: http://localhost:3000/token")
    print("UserInfo endpoint: http://localhost:3000/userinfo")
    app.run(debug=True, port=3000)