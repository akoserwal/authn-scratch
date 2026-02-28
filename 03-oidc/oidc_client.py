"""
OpenID Connect Client
Demonstrates OIDC flows and ID token validation.
"""

from flask import Flask, request, jsonify, render_template_string, session, redirect
import requests
import secrets
import jwt
from urllib.parse import urlencode
import time

app = Flask(__name__)
app.secret_key = 'oidc-client-secret'

# OIDC Configuration
OIDC_CONFIG = {
    'client_id': 'oidc-demo',
    'client_secret': 'oidc-secret',
    'discovery_url': 'http://localhost:3000/.well-known/openid_configuration',
    'redirect_uri': 'http://localhost:3003/callback',
    'scope': 'openid profile email'
}

# Cache for OIDC discovery and JWKS
discovery_cache = {}
jwks_cache = {}

CLIENT_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>OpenID Connect Client Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        button { padding: 8px 16px; margin: 5px; background: #007bff; color: white; border: none; border-radius: 3px; cursor: pointer; }
        button:hover { background: #0056b3; }
        button.secondary { background: #6c757d; }
        .response { background: #f8f9fa; padding: 10px; margin: 10px 0; border-radius: 3px; white-space: pre-wrap; font-family: monospace; font-size: 12px; }
        .error { background: #f8d7da; color: #721c24; }
        .success { background: #d4edda; color: #155724; }
        .info { background: #e7f3ff; padding: 10px; border-radius: 3px; }
        .user-info { background: #e8f5e8; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .token-info { background: #fff3cd; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .claims { display: grid; grid-template-columns: 1fr 2fr; gap: 10px; margin: 10px 0; }
        .claims div { padding: 5px; border: 1px solid #eee; }
        .flow-selector { margin: 10px 0; }
    </style>
</head>
<body>
    <h1>OpenID Connect Client Demo</h1>
    
    <div class="info">
        <strong>OpenID Connect Learning Lab</strong><br>
        Experience different OIDC flows and examine ID tokens with user identity claims.
    </div>
    
    <div class="section">
        <h2>Authentication Status</h2>
        {% if id_token_claims %}
            <div class="user-info">
                <h3>✅ Authenticated via OpenID Connect</h3>
                <div class="claims">
                    <div><strong>Subject (sub):</strong></div><div>{{ id_token_claims.sub }}</div>
                    <div><strong>Name:</strong></div><div>{{ id_token_claims.name or 'N/A' }}</div>
                    <div><strong>Email:</strong></div><div>{{ id_token_claims.email or 'N/A' }}</div>
                    <div><strong>Issuer:</strong></div><div>{{ id_token_claims.iss }}</div>
                    <div><strong>Audience:</strong></div><div>{{ id_token_claims.aud }}</div>
                    <div><strong>Auth Time:</strong></div><div>{{ id_token_claims.auth_time | timestamp }}</div>
                </div>
            </div>
            <button onclick="logout()">Logout</button>
            <button onclick="refreshUserInfo()">Get UserInfo</button>
        {% else %}
            <p>❌ Not authenticated</p>
            
            <div class="flow-selector">
                <h4>Choose OIDC Flow:</h4>
                <button onclick="startAuthCodeFlow()">Authorization Code Flow</button>
                <button onclick="startImplicitFlow()" class="secondary">Implicit Flow (ID Token)</button>
                <button onclick="startHybridFlow()" class="secondary">Hybrid Flow</button>
            </div>
        {% endif %}
    </div>
    
    {% if id_token_raw %}
    <div class="section">
        <h2>ID Token Analysis</h2>
        <div class="token-info">
            <h4>Raw ID Token (JWT):</h4>
            <div class="response success" style="word-break: break-all;">{{ id_token_raw }}</div>
            
            <h4>Decoded Header:</h4>
            <div class="response">{{ id_token_header | tojson(indent=2) }}</div>
            
            <h4>Decoded Claims:</h4>
            <div class="response">{{ id_token_claims | tojson(indent=2) }}</div>
            
            <button onclick="validateToken()">Validate ID Token</button>
        </div>
    </div>
    {% endif %}
    
    <div class="section">
        <h2>OIDC Concepts</h2>
        <ul>
            <li><strong>ID Token:</strong> JWT containing user identity claims</li>
            <li><strong>UserInfo Endpoint:</strong> Additional claims via API call</li>
            <li><strong>Scopes:</strong> openid (required), profile, email</li>
            <li><strong>Claims:</strong> sub, name, email, auth_time, etc.</li>
            <li><strong>Discovery:</strong> /.well-known/openid_configuration</li>
        </ul>
    </div>
    
    <div class="section">
        <h2>Debug & Testing</h2>
        <button onclick="getDiscovery()">Get OIDC Discovery</button>
        <button onclick="getJWKS()">Get JWKS (Public Keys)</button>
        <button onclick="introspectToken()">Introspect Access Token</button>
        <div id="debugResponse" class="response"></div>
    </div>

    <script>
        function startAuthCodeFlow() {
            window.location.href = '/login?response_type=code';
        }
        
        function startImplicitFlow() {
            window.location.href = '/login?response_type=id_token';
        }
        
        function startHybridFlow() {
            window.location.href = '/login?response_type=code+id_token';
        }
        
        function logout() {
            fetch('/logout', { method: 'POST' })
                .then(() => window.location.reload());
        }
        
        function refreshUserInfo() {
            fetch('/userinfo')
                .then(response => response.json())
                .then(data => {
                    document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
                    document.getElementById('debugResponse').className = 'response success';
                });
        }
        
        async function validateToken() {
            const response = await fetch('/validate-token');
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = response.ok ? 'response success' : 'response error';
        }
        
        async function getDiscovery() {
            const response = await fetch('/debug/discovery');
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = 'response success';
        }
        
        async function getJWKS() {
            const response = await fetch('/debug/jwks');
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = 'response success';
        }
        
        async function introspectToken() {
            const response = await fetch('/debug/introspect');
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = response.ok ? 'response success' : 'response error';
        }
    </script>
</body>
</html>
'''

def get_discovery_document():
    """Fetch and cache OIDC discovery document"""
    if 'discovery' not in discovery_cache:
        response = requests.get(OIDC_CONFIG['discovery_url'])
        response.raise_for_status()
        discovery_cache['discovery'] = response.json()
    return discovery_cache['discovery']

def get_jwks():
    """Fetch and cache JWKS (JSON Web Key Set)"""
    if 'jwks' not in jwks_cache:
        discovery = get_discovery_document()
        response = requests.get(discovery['jwks_uri'])
        response.raise_for_status()
        jwks_cache['jwks'] = response.json()
    return jwks_cache['jwks']

def validate_id_token(id_token_str):
    """Validate ID token signature and claims"""
    try:
        # Get JWKS for signature verification
        jwks = get_jwks()
        
        # Decode header to get key ID
        header = jwt.get_unverified_header(id_token_str)
        
        # Find the right key
        key = None
        for jwk_key in jwks['keys']:
            if jwk_key.get('kid') == header.get('kid'):
                key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk_key)
                break
        
        if not key:
            return {'valid': False, 'error': 'Key not found in JWKS'}
        
        # Verify and decode token
        claims = jwt.decode(
            id_token_str,
            key,
            algorithms=['RS256'],
            audience=OIDC_CONFIG['client_id'],
            issuer=get_discovery_document()['issuer']
        )
        
        # Additional validations
        now = time.time()
        if claims['exp'] < now:
            return {'valid': False, 'error': 'Token expired'}
        
        if claims['iat'] > now + 300:  # Allow 5 min clock skew
            return {'valid': False, 'error': 'Token issued in future'}
        
        return {'valid': True, 'claims': claims}
        
    except jwt.InvalidTokenError as e:
        return {'valid': False, 'error': str(e)}

@app.template_filter('timestamp')
def timestamp_filter(timestamp):
    """Convert timestamp to readable format"""
    if timestamp:
        return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(timestamp))
    return 'N/A'

@app.route('/')
def index():
    """Main OIDC client page"""
    id_token_claims = session.get('id_token_claims')
    id_token_raw = session.get('id_token_raw')
    id_token_header = session.get('id_token_header')
    
    return render_template_string(CLIENT_TEMPLATE, 
                                id_token_claims=id_token_claims,
                                id_token_raw=id_token_raw,
                                id_token_header=id_token_header)

@app.route('/login')
def login():
    """Start OIDC authentication flow"""
    discovery = get_discovery_document()
    
    response_type = request.args.get('response_type', 'code')
    
    # Generate state and nonce for security
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    session['oauth_state'] = state
    session['oauth_nonce'] = nonce
    
    # Build authorization URL
    auth_params = {
        'response_type': response_type,
        'client_id': OIDC_CONFIG['client_id'],
        'redirect_uri': OIDC_CONFIG['redirect_uri'],
        'scope': OIDC_CONFIG['scope'],
        'state': state,
        'nonce': nonce
    }
    
    auth_url = f"{discovery['authorization_endpoint']}?{urlencode(auth_params)}"
    return redirect(auth_url)

@app.route('/callback')
def callback():
    """OIDC callback handler"""
    error = request.args.get('error')
    if error:
        return jsonify({'error': error}), 400
    
    # Verify state
    state = request.args.get('state')
    if state != session.get('oauth_state'):
        return jsonify({'error': 'invalid_state'}), 400
    
    code = request.args.get('code')
    id_token_str = request.args.get('id_token')
    
    try:
        # Handle different response types
        if code:
            # Authorization Code Flow - exchange code for tokens
            discovery = get_discovery_document()
            token_data = {
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': OIDC_CONFIG['redirect_uri'],
                'client_id': OIDC_CONFIG['client_id'],
                'client_secret': OIDC_CONFIG['client_secret']
            }
            
            response = requests.post(discovery['token_endpoint'], data=token_data)
            response.raise_for_status()
            token_response = response.json()
            
            session['access_token'] = token_response['access_token']
            id_token_str = token_response['id_token']
        
        # Process ID Token (from code exchange or implicit flow)
        if id_token_str:
            # Decode without verification first (for display)
            header = jwt.get_unverified_header(id_token_str)
            claims = jwt.decode(id_token_str, options={"verify_signature": False})
            
            # Verify nonce if present
            if 'nonce' in claims and claims['nonce'] != session.get('oauth_nonce'):
                return jsonify({'error': 'invalid_nonce'}), 400
            
            # Store token info
            session['id_token_raw'] = id_token_str
            session['id_token_header'] = header
            session['id_token_claims'] = claims
        
        # Clean up
        session.pop('oauth_state', None)
        session.pop('oauth_nonce', None)
        
        return redirect('/')
        
    except Exception as e:
        return jsonify({'error': 'callback_failed', 'details': str(e)}), 500

@app.route('/logout', methods=['POST'])
def logout():
    """Clear session"""
    session.clear()
    return jsonify({'message': 'Logged out'})

@app.route('/userinfo')
def userinfo():
    """Get additional user info from UserInfo endpoint"""
    access_token = session.get('access_token')
    if not access_token:
        return jsonify({'error': 'no_access_token'}), 401
    
    try:
        discovery = get_discovery_document()
        headers = {'Authorization': f'Bearer {access_token}'}
        response = requests.get(discovery['userinfo_endpoint'], headers=headers)
        response.raise_for_status()
        return jsonify(response.json())
    except Exception as e:
        return jsonify({'error': 'userinfo_failed', 'details': str(e)}), 500

@app.route('/validate-token')
def validate_token_endpoint():
    """Validate the stored ID token"""
    id_token_str = session.get('id_token_raw')
    if not id_token_str:
        return jsonify({'error': 'no_id_token'}), 400
    
    result = validate_id_token(id_token_str)
    return jsonify(result)

@app.route('/debug/discovery')
def debug_discovery():
    """Get OIDC discovery document"""
    try:
        discovery = get_discovery_document()
        return jsonify(discovery)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/debug/jwks')
def debug_jwks():
    """Get JWKS"""
    try:
        jwks = get_jwks()
        return jsonify(jwks)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/debug/introspect')
def debug_introspect():
    """Introspect access token"""
    access_token = session.get('access_token')
    if not access_token:
        return jsonify({'error': 'no_access_token'}), 400
    
    try:
        response = requests.post('http://localhost:3000/introspect', 
                               data={'token': access_token})
        response.raise_for_status()
        return jsonify(response.json())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("OIDC Client running on http://localhost:3003")
    print("Make sure OIDC Provider is running on http://localhost:3000")
    app.run(debug=True, port=3003)