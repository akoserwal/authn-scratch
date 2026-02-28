"""
OpenID Connect Provider
Extends OAuth 2.0 with identity layer - issues ID tokens with user identity claims.
"""

from flask import Flask, request, jsonify, render_template_string, redirect, session
import secrets
import time
import jwt
from datetime import datetime, timedelta
from jwcrypto import jwk, jwt as jwc_jwt
from urllib.parse import urlencode
import json

app = Flask(__name__)
app.secret_key = 'oidc-provider-secret'

# Generate RSA key pair for signing ID tokens
private_key = jwk.JWK.generate(kty='RSA', size=2048)
public_key = private_key.export_public()

# Client registration
clients = {
    'oidc-demo': {
        'client_secret': 'oidc-secret',
        'redirect_uris': ['http://localhost:3003/callback'],
        'name': 'OIDC Demo App',
        'response_types': ['code', 'id_token', 'token'],
        'scopes': ['openid', 'profile', 'email']
    }
}

# User database with additional OIDC claims
users = {
    'alice': {
        'password': 'secret',
        'profile': {
            'sub': 'alice_123',
            'name': 'Alice Smith',
            'given_name': 'Alice',
            'family_name': 'Smith',
            'email': 'alice@example.com',
            'email_verified': True,
            'picture': 'https://example.com/alice.jpg',
            'locale': 'en-US',
            'updated_at': int(time.time())
        }
    },
    'bob': {
        'password': 'test123',
        'profile': {
            'sub': 'bob_456',
            'name': 'Bob Johnson',
            'given_name': 'Bob',
            'family_name': 'Johnson',
            'email': 'bob@example.com',
            'email_verified': True,
            'picture': 'https://example.com/bob.jpg',
            'locale': 'en-US',
            'updated_at': int(time.time())
        }
    }
}

# Storage
auth_codes = {}
access_tokens = {}
id_tokens = {}

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>OpenID Connect Provider - Login</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 400px; margin: 100px auto; padding: 20px; }
        .form-group { margin: 15px 0; }
        label { display: block; margin-bottom: 5px; }
        input { width: 100%; padding: 8px; border: 1px solid #ddd; border-radius: 3px; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 3px; margin: 5px 0; }
        .error { color: red; margin: 10px 0; }
        .info { background: #e7f3ff; padding: 15px; margin: 10px 0; border-radius: 3px; }
        .scope { margin: 5px 0; }
        .scope input { width: auto; margin-right: 10px; }
    </style>
</head>
<body>
    <h2>OpenID Connect Provider</h2>
    <div class="info">
        <strong>{{ client_name }}</strong> wants to:
        <div style="margin-top: 10px;">
            {% for scope in scopes %}
                <div class="scope">
                    {% if scope == 'openid' %}
                        ✓ Verify your identity
                    {% elif scope == 'profile' %}
                        ✓ Access your basic profile (name, picture)
                    {% elif scope == 'email' %}
                        ✓ Access your email address
                    {% else %}
                        ✓ {{ scope }}
                    {% endif %}
                </div>
            {% endfor %}
        </div>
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
        <button type="submit" name="action" value="authorize">Login & Authorize</button>
        <button type="submit" name="action" value="deny">Deny</button>
    </form>
    
    <div style="margin-top: 20px; font-size: 12px; color: #666;">
        Test credentials: alice/secret or bob/test123
    </div>
</body>
</html>
'''

def create_id_token(user_id, client_id, nonce=None, auth_time=None):
    """Create an OpenID Connect ID Token (JWT)"""
    user = users[user_id]
    now = int(time.time())
    
    # ID Token claims (required and optional)
    claims = {
        'iss': 'http://localhost:3000',  # Issuer
        'sub': user['profile']['sub'],   # Subject (user identifier)
        'aud': client_id,                # Audience (client ID)
        'exp': now + 3600,               # Expiration time (1 hour)
        'iat': now,                      # Issued at
        'auth_time': auth_time or now,   # Authentication time
    }
    
    # Add nonce if provided (for replay protection)
    if nonce:
        claims['nonce'] = nonce
    
    # Add profile claims based on scope
    claims.update({
        'name': user['profile']['name'],
        'given_name': user['profile']['given_name'],
        'family_name': user['profile']['family_name'],
        'email': user['profile']['email'],
        'email_verified': user['profile']['email_verified'],
        'picture': user['profile']['picture'],
        'locale': user['profile']['locale'],
        'updated_at': user['profile']['updated_at']
    })
    
    # Sign with RSA256
    token = jwt.encode(claims, private_key.export_to_pem(private_key=True, password=None), algorithm='RS256')
    return token

@app.route('/.well-known/openid_configuration')
def openid_configuration():
    """OpenID Connect Discovery endpoint"""
    base_url = 'http://localhost:3000'
    
    return jsonify({
        'issuer': base_url,
        'authorization_endpoint': f'{base_url}/authorize',
        'token_endpoint': f'{base_url}/token',
        'userinfo_endpoint': f'{base_url}/userinfo',
        'jwks_uri': f'{base_url}/jwks',
        'registration_endpoint': f'{base_url}/register',
        'scopes_supported': ['openid', 'profile', 'email'],
        'response_types_supported': ['code', 'id_token', 'code id_token', 'token'],
        'grant_types_supported': ['authorization_code', 'implicit'],
        'subject_types_supported': ['public'],
        'id_token_signing_alg_values_supported': ['RS256'],
        'token_endpoint_auth_methods_supported': ['client_secret_post', 'client_secret_basic'],
        'claims_supported': [
            'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
            'name', 'given_name', 'family_name', 'email', 'email_verified',
            'picture', 'locale', 'updated_at'
        ]
    })

@app.route('/jwks')
def jwks():
    """JSON Web Key Set endpoint - public keys for token verification"""
    return jsonify({
        'keys': [json.loads(public_key)]
    })

@app.route('/authorize')
def authorize():
    """OpenID Connect Authorization Endpoint"""
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    response_type = request.args.get('response_type', 'code')
    scope = request.args.get('scope', 'openid')
    state = request.args.get('state', '')
    nonce = request.args.get('nonce')  # OIDC parameter
    
    # Validate OpenID Connect scope
    scopes = scope.split()
    if 'openid' not in scopes:
        return redirect(f"{redirect_uri}?error=invalid_scope&state={state}")
    
    # Validate client
    if client_id not in clients:
        return jsonify({'error': 'invalid_client'}), 400
    
    client = clients[client_id]
    
    # Validate redirect URI
    if redirect_uri not in client['redirect_uris']:
        return jsonify({'error': 'invalid_redirect_uri'}), 400
    
    # Store authorization request
    session['auth_request'] = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': response_type,
        'scope': scope,
        'scopes': scopes,
        'state': state,
        'nonce': nonce
    }
    
    return render_template_string(LOGIN_TEMPLATE, 
                                client_name=client['name'], 
                                scopes=scopes)

@app.route('/authorize', methods=['POST'])
def authorize_post():
    """Handle OIDC authorization"""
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
        return render_template_string(LOGIN_TEMPLATE,
                                    client_name=clients[auth_request['client_id']]['name'],
                                    scopes=auth_request['scopes'],
                                    error='Invalid credentials')
    
    auth_time = int(time.time())
    
    # Handle different response types
    if auth_request['response_type'] == 'code':
        # Authorization Code Flow
        code = secrets.token_urlsafe(32)
        auth_codes[code] = {
            'client_id': auth_request['client_id'],
            'user_id': username,
            'redirect_uri': auth_request['redirect_uri'],
            'scope': auth_request['scope'],
            'nonce': auth_request['nonce'],
            'auth_time': auth_time,
            'expires_at': time.time() + 600
        }
        
        params = {'code': code, 'state': auth_request['state']}
        
    elif auth_request['response_type'] == 'id_token':
        # Implicit Flow (ID Token only)
        id_token = create_id_token(username, auth_request['client_id'], 
                                 auth_request['nonce'], auth_time)
        params = {'id_token': id_token, 'state': auth_request['state']}
        
    elif auth_request['response_type'] == 'code id_token':
        # Hybrid Flow
        code = secrets.token_urlsafe(32)
        auth_codes[code] = {
            'client_id': auth_request['client_id'],
            'user_id': username,
            'redirect_uri': auth_request['redirect_uri'],
            'scope': auth_request['scope'],
            'nonce': auth_request['nonce'],
            'auth_time': auth_time,
            'expires_at': time.time() + 600
        }
        
        id_token = create_id_token(username, auth_request['client_id'], 
                                 auth_request['nonce'], auth_time)
        params = {'code': code, 'id_token': id_token, 'state': auth_request['state']}
    
    session.pop('auth_request', None)
    return redirect(f"{auth_request['redirect_uri']}?{urlencode(params)}")

@app.route('/token', methods=['POST'])
def token():
    """OIDC Token Endpoint - returns access token and ID token"""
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
    
    # Check expiration and match client/redirect_uri
    if (time.time() > code_data['expires_at'] or 
        code_data['client_id'] != client_id or 
        code_data['redirect_uri'] != redirect_uri):
        auth_codes.pop(code, None)
        return jsonify({'error': 'invalid_grant'}), 400
    
    # Generate tokens
    access_token = secrets.token_urlsafe(32)
    id_token = create_id_token(code_data['user_id'], client_id, 
                              code_data['nonce'], code_data['auth_time'])
    
    # Store access token
    access_tokens[access_token] = {
        'client_id': client_id,
        'user_id': code_data['user_id'],
        'scope': code_data['scope'],
        'expires_at': time.time() + 3600
    }
    
    # Delete used code
    del auth_codes[code]
    
    response = {
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
        'id_token': id_token,
        'scope': code_data['scope']
    }
    
    return jsonify(response)

@app.route('/userinfo')
def userinfo():
    """OIDC UserInfo Endpoint"""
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
    scopes = token_data['scope'].split()
    
    # Return claims based on scope
    userinfo = {'sub': user['profile']['sub']}
    
    if 'profile' in scopes:
        userinfo.update({
            'name': user['profile']['name'],
            'given_name': user['profile']['given_name'],
            'family_name': user['profile']['family_name'],
            'picture': user['profile']['picture'],
            'locale': user['profile']['locale'],
            'updated_at': user['profile']['updated_at']
        })
    
    if 'email' in scopes:
        userinfo.update({
            'email': user['profile']['email'],
            'email_verified': user['profile']['email_verified']
        })
    
    return jsonify(userinfo)

@app.route('/debug')
def debug():
    """Debug endpoint"""
    return jsonify({
        'active_codes': len(auth_codes),
        'active_tokens': len(access_tokens),
        'public_key_kid': json.loads(public_key).get('kid', 'none')
    })

if __name__ == '__main__':
    print("OpenID Connect Provider running on http://localhost:3000")
    print("Discovery endpoint: http://localhost:3000/.well-known/openid_configuration")
    print("JWKS endpoint: http://localhost:3000/jwks")
    app.run(debug=True, port=3000)