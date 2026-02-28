"""
PKCE OAuth 2.0 Client
Demonstrates PKCE implementation for public clients (SPAs, mobile apps).
"""

from flask import Flask, request, jsonify, render_template_string, session, redirect
import requests
import secrets
import hashlib
import base64
import json
import os
from urllib.parse import urlencode

app = Flask(__name__)
app.secret_key = 'pkce-client-secret'

# Configure session for OAuth flow
app.config.update(
    SESSION_COOKIE_SECURE=False,  # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=1800  # 30 minutes
)

# In-memory fallback for PKCE session data (development only)
pkce_store = {}

def store_pkce_data(state, verifier, client_ip):
    """Store PKCE data with IP-based key as fallback"""
    pkce_store[f"{client_ip}_oauth"] = {
        'state': state,
        'code_verifier': verifier
    }

def get_pkce_state(client_ip):
    """Get state from session or fallback store"""
    # Try session first
    if 'oauth_state' in session:
        return session.get('oauth_state')
    # Fallback to IP-based store
    return pkce_store.get(f"{client_ip}_oauth", {}).get('state')

def get_pkce_verifier(client_ip):
    """Get code verifier from session or fallback store"""
    # Try session first
    if 'code_verifier' in session:
        return session.get('code_verifier')
    # Fallback to IP-based store
    return pkce_store.get(f"{client_ip}_oauth", {}).get('code_verifier')

def clear_pkce_data(client_ip):
    """Clear PKCE data from both session and fallback"""
    session.pop('oauth_state', None)
    session.pop('code_verifier', None)
    session.pop('pkce_params', None)
    pkce_store.pop(f"{client_ip}_oauth", None)

# PKCE Client Configuration
PKCE_CONFIG = {
    'client_id': 'spa-client',
    # No client_secret for public clients!
    'authorization_endpoint': 'http://localhost:3000/authorize',
    'token_endpoint': 'http://localhost:3000/token',
    'userinfo_endpoint': 'http://localhost:3000/userinfo',
    'redirect_uri': 'http://localhost:3005/callback',
    'scope': 'read profile'
}

def generate_code_verifier():
    """Generate cryptographically random code verifier (43-128 chars)"""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('utf-8').rstrip('=')

def generate_code_challenge(verifier, method='S256'):
    """Generate code challenge from verifier"""
    if method == 'plain':
        return verifier
    elif method == 'S256':
        digest = hashlib.sha256(verifier.encode('utf-8')).digest()
        return base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')
    else:
        raise ValueError(f"Unsupported method: {method}")

CLIENT_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>PKCE OAuth Client Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        button { padding: 8px 16px; margin: 5px; background: #007bff; color: white; border: none; border-radius: 3px; cursor: pointer; }
        button:hover { background: #0056b3; }
        button.danger { background: #dc3545; }
        button.success { background: #28a745; }
        .response { background: #f8f9fa; padding: 10px; margin: 10px 0; border-radius: 3px; white-space: pre-wrap; font-family: monospace; font-size: 12px; }
        .error { background: #f8d7da; color: #721c24; }
        .success-bg { background: #d4edda; color: #155724; }
        .info { background: #e7f3ff; padding: 10px; border-radius: 3px; }
        .user-info { background: #e8f5e8; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .pkce-info { background: #fff3cd; padding: 15px; border-radius: 5px; margin: 10px 0; font-family: monospace; font-size: 12px; }
        .flow-step { background: #f8f9fa; padding: 10px; margin: 5px 0; border-left: 4px solid #007bff; }
    </style>
</head>
<body>
    <h1>PKCE OAuth 2.0 Client Demo</h1>
    
    <div class="info">
        <strong>PKCE (Proof Key for Code Exchange)</strong><br>
        Secure OAuth 2.0 flow for public clients without client secrets.
    </div>
    
    <div class="section">
        <h2>Authentication Status</h2>
        {% if user_info %}
            <div class="user-info">
                <h3>✅ Authenticated via PKCE</h3>
                <p><strong>User:</strong> {{ user_info.sub }}</p>
                <p><strong>Email:</strong> {{ user_info.email }}</p>
                <p><strong>Scope:</strong> {{ user_info.scope }}</p>
                <p><strong>Client ID:</strong> {{ user_info.client_id }}</p>
            </div>
            <button onclick="logout()">Logout</button>
            <button onclick="refreshUserInfo()">Refresh User Info</button>
        {% else %}
            <p>❌ Not authenticated</p>
            <button onclick="startPKCEFlow()">Login with PKCE</button>
            <button onclick="startPlainPKCE()" class="danger">Login with Plain PKCE</button>
        {% endif %}
    </div>
    
    {% if pkce_params %}
    <div class="section">
        <h2>PKCE Parameters (Current Session)</h2>
        <div class="pkce-info">
            <strong>Code Verifier:</strong> {{ pkce_params.code_verifier }}<br>
            <strong>Code Challenge:</strong> {{ pkce_params.code_challenge }}<br>
            <strong>Challenge Method:</strong> {{ pkce_params.code_challenge_method }}<br>
            <strong>State:</strong> {{ pkce_params.state }}
        </div>
    </div>
    {% endif %}
    
    <div class="grid">
        <div class="section">
            <h2>PKCE Flow Steps</h2>
            <div class="flow-step">
                <strong>1. Generate Code Verifier</strong><br>
                43-128 character random string
            </div>
            <div class="flow-step">
                <strong>2. Create Code Challenge</strong><br>
                SHA256(code_verifier) base64url-encoded
            </div>
            <div class="flow-step">
                <strong>3. Authorization Request</strong><br>
                Include code_challenge & method
            </div>
            <div class="flow-step">
                <strong>4. User Authentication</strong><br>
                Server stores code_challenge
            </div>
            <div class="flow-step">
                <strong>5. Token Exchange</strong><br>
                Send code + code_verifier
            </div>
            <div class="flow-step">
                <strong>6. PKCE Verification</strong><br>
                Server validates challenge/verifier
            </div>
        </div>
        
        <div class="section">
            <h2>Security Benefits</h2>
            <ul>
                <li><strong>No Client Secret:</strong> Safe for mobile/SPA</li>
                <li><strong>Code Interception Protection:</strong> Useless without verifier</li>
                <li><strong>Dynamic Secrets:</strong> New verifier per flow</li>
                <li><strong>Cryptographic Binding:</strong> SHA256 verification</li>
            </ul>
            
            <h3>Threat Mitigation:</h3>
            <ul>
                <li>✅ Authorization code interception</li>
                <li>✅ Malicious apps on same device</li>
                <li>✅ Network eavesdropping</li>
                <li>✅ Replay attacks</li>
            </ul>
        </div>
    </div>
    
    <div class="section">
        <h2>Debug & Testing</h2>
        <button onclick="generatePKCEParams()">Generate New PKCE Params</button>
        <button onclick="testInvalidVerifier()" class="danger">Test Invalid Verifier</button>
        <button onclick="getServerStatus()">Get Server Status</button>
        <div id="debugResponse" class="response"></div>
    </div>

    <script>
        function startPKCEFlow() {
            window.location.href = '/login?method=S256';
        }
        
        function startPlainPKCE() {
            // Plain method is less secure but simpler
            window.location.href = '/login?method=plain';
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
                    document.getElementById('debugResponse').className = 'response success-bg';
                });
        }
        
        async function generatePKCEParams() {
            const response = await fetch('/generate-pkce');
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = 'response success-bg';
        }
        
        async function testInvalidVerifier() {
            const response = await fetch('/test-invalid-verifier', { method: 'POST' });
            const data = await response.json();
            document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
            document.getElementById('debugResponse').className = response.ok ? 'response success-bg' : 'response error';
        }
        
        async function getServerStatus() {
            try {
                const response = await fetch('http://localhost:3000/debug');
                const data = await response.json();
                document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('debugResponse').className = 'response success-bg';
            } catch (error) {
                document.getElementById('debugResponse').textContent = 'Error: ' + error.message;
                document.getElementById('debugResponse').className = 'response error';
            }
        }
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    """Main PKCE client page"""
    user_info = session.get('user_info')
    pkce_params = session.get('pkce_params')
    
    return render_template_string(CLIENT_TEMPLATE, 
                                user_info=user_info,
                                pkce_params=pkce_params)

@app.route('/login')
def login():
    """Start PKCE OAuth 2.0 flow"""
    method = request.args.get('method', 'S256')
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    
    # Generate PKCE parameters
    code_verifier = generate_code_verifier()
    code_challenge = generate_code_challenge(code_verifier, method)
    state = secrets.token_urlsafe(32)
    
    # Store PKCE parameters in session AND fallback
    session['code_verifier'] = code_verifier
    session['oauth_state'] = state
    session['pkce_params'] = {
        'code_verifier': code_verifier,
        'code_challenge': code_challenge,
        'code_challenge_method': method,
        'state': state
    }
    session.permanent = True
    
    # Store in fallback store
    store_pkce_data(state, code_verifier, client_ip)
    
    # Build authorization URL with PKCE parameters
    auth_params = {
        'response_type': 'code',
        'client_id': PKCE_CONFIG['client_id'],
        'redirect_uri': PKCE_CONFIG['redirect_uri'],
        'scope': PKCE_CONFIG['scope'],
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': method
    }
    
    auth_url = f"{PKCE_CONFIG['authorization_endpoint']}?{urlencode(auth_params)}"
    return redirect(auth_url)

@app.route('/callback')
def callback():
    """PKCE OAuth 2.0 callback"""
    error = request.args.get('error')
    if error:
        return jsonify({
            'error': error,
            'description': request.args.get('error_description')
        }), 400
    
    # Verify state with enhanced fallback
    received_state = request.args.get('state')
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    stored_state = get_pkce_state(client_ip)
    
    if not received_state:
        return jsonify({'error': 'missing_state', 'debug': 'No state parameter in callback'}), 400
    
    if not stored_state:
        return jsonify({
            'error': 'invalid_state', 
            'debug': 'No stored state in session or fallback store - session expired and no backup',
            'suggestion': 'Clear browser data and try logging in again',
            'session_keys': list(session.keys()),
            'fallback_keys': list(pkce_store.keys()),
            'client_ip': client_ip
        }), 400
    
    if received_state != stored_state:
        return jsonify({
            'error': 'invalid_state',
            'debug': f'State mismatch - received: {received_state[:10]}..., stored: {stored_state[:10]}...',
            'suggestion': 'Possible CSRF attack or session corruption',
            'used_fallback': 'oauth_state' not in session
        }), 400
    
    code = request.args.get('code')
    if not code:
        return jsonify({'error': 'missing_code'}), 400
    
    # Exchange code for access token with PKCE verification
    code_verifier = get_pkce_verifier(client_ip)
    if not code_verifier:
        return jsonify({
            'error': 'missing_code_verifier',
            'debug': 'No code verifier in session or fallback store',
            'suggestion': 'Session expired - restart login flow'
        }), 400
    
    token_data = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': PKCE_CONFIG['redirect_uri'],
        'client_id': PKCE_CONFIG['client_id'],
        'code_verifier': code_verifier  # PKCE parameter
        # Note: No client_secret for public clients
    }
    
    try:
        response = requests.post(PKCE_CONFIG['token_endpoint'], data=token_data)
        response.raise_for_status()
        token_info = response.json()
        
        # Store access token
        session['access_token'] = token_info['access_token']
        session['token_type'] = token_info['token_type']
        session['scope'] = token_info['scope']
        
        # Get user info
        headers = {'Authorization': f"Bearer {token_info['access_token']}"}
        userinfo_response = requests.get(PKCE_CONFIG['userinfo_endpoint'], headers=headers)
        userinfo_response.raise_for_status()
        
        session['user_info'] = userinfo_response.json()
        
        # Clean up PKCE parameters from both stores
        clear_pkce_data(client_ip)
        
        return redirect('/')
        
    except requests.RequestException as e:
        return jsonify({
            'error': 'token_exchange_failed',
            'details': str(e),
            'response': response.text if 'response' in locals() else None
        }), 500

@app.route('/logout', methods=['POST'])
def logout():
    """Clear session"""
    session.clear()
    return jsonify({'message': 'Logged out'})

@app.route('/userinfo')
def userinfo():
    """Get user info using stored access token"""
    access_token = session.get('access_token')
    if not access_token:
        return jsonify({'error': 'no_access_token'}), 401
    
    try:
        headers = {'Authorization': f"Bearer {access_token}"}
        response = requests.get(PKCE_CONFIG['userinfo_endpoint'], headers=headers)
        response.raise_for_status()
        return jsonify(response.json())
    except requests.RequestException as e:
        return jsonify({'error': 'userinfo_failed', 'details': str(e)}), 500

@app.route('/generate-pkce')
def generate_pkce():
    """Generate new PKCE parameters for demonstration"""
    verifier = generate_code_verifier()
    challenge_s256 = generate_code_challenge(verifier, 'S256')
    challenge_plain = generate_code_challenge(verifier, 'plain')
    
    return jsonify({
        'code_verifier': verifier,
        'code_challenge_S256': challenge_s256,
        'code_challenge_plain': challenge_plain,
        'verifier_length': len(verifier),
        'challenge_length': len(challenge_s256),
        'description': 'Fresh PKCE parameters generated'
    })

@app.route('/test-invalid-verifier', methods=['POST'])
def test_invalid_verifier():
    """Test token exchange with invalid code verifier"""
    # This will fail at the authorization server
    invalid_verifier = 'invalid-code-verifier'
    
    token_data = {
        'grant_type': 'authorization_code',
        'code': 'dummy-code',  # This will fail anyway
        'redirect_uri': PKCE_CONFIG['redirect_uri'],
        'client_id': PKCE_CONFIG['client_id'],
        'code_verifier': invalid_verifier
    }
    
    try:
        response = requests.post(PKCE_CONFIG['token_endpoint'], data=token_data)
        return jsonify({
            'test': 'Invalid Code Verifier',
            'status_code': response.status_code,
            'response': response.json(),
            'expected': 'Should fail with invalid_grant'
        })
    except Exception as e:
        return jsonify({
            'test': 'Invalid Code Verifier',
            'error': str(e),
            'expected': 'Request should fail'
        })

@app.route('/debug-session')
def debug_session():
    """Debug session state for troubleshooting"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    return jsonify({
        'session_keys': list(session.keys()),
        'has_oauth_state': 'oauth_state' in session,
        'oauth_state_length': len(session.get('oauth_state', '')) if session.get('oauth_state') else 0,
        'has_code_verifier': 'code_verifier' in session,
        'has_access_token': 'access_token' in session,
        'has_user_info': 'user_info' in session,
        'has_pkce_params': 'pkce_params' in session,
        'session_id': session.get('_id', 'No session ID'),
        'client_ip': client_ip,
        'fallback_store_keys': list(pkce_store.keys()),
        'fallback_has_data': f"{client_ip}_oauth" in pkce_store,
        'session_permanent': session.permanent
    })

if __name__ == '__main__':
    print("PKCE Client running on http://localhost:3005")
    print("Make sure PKCE server is running on http://localhost:3000")
    app.run(debug=True, port=3005)