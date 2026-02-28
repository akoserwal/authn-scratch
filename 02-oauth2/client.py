"""
OAuth 2.0 Client Application
Demonstrates the OAuth 2.0 Authorization Code flow from a client perspective.
"""

from flask import Flask, request, jsonify, render_template_string, session, redirect
import requests
import secrets
import json
import os
from urllib.parse import urlencode

app = Flask(__name__)
app.secret_key = 'client-secret'

# Configure session for OAuth flow
app.config.update(
    SESSION_COOKIE_SECURE=False,  # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=1800  # 30 minutes
)

# In-memory fallback for session data (development only)
session_store = {}

def store_oauth_state(state, client_ip):
    """Store state with IP-based key as fallback"""
    session_store[f"{client_ip}_oauth_state"] = state
    return state

def get_oauth_state(client_ip):
    """Get state from session or fallback store"""
    # Try session first
    if 'oauth_state' in session:
        return session.get('oauth_state')
    # Fallback to IP-based store
    return session_store.get(f"{client_ip}_oauth_state")

def clear_oauth_state(client_ip):
    """Clear state from both session and fallback"""
    session.pop('oauth_state', None)
    session_store.pop(f"{client_ip}_oauth_state", None)

# OAuth 2.0 Configuration
OAUTH_CONFIG = {
    'client_id': 'demo-client',
    'client_secret': 'demo-secret',
    'authorization_endpoint': 'http://localhost:3000/authorize',
    'token_endpoint': 'http://localhost:3000/token',
    'userinfo_endpoint': 'http://localhost:3000/userinfo',
    'redirect_uri': 'http://localhost:3002/callback',
    'scope': 'read profile'
}

CLIENT_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>OAuth 2.0 Client Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        button { padding: 8px 16px; margin: 5px; background: #007bff; color: white; border: none; border-radius: 3px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .response { background: #f8f9fa; padding: 10px; margin: 10px 0; border-radius: 3px; white-space: pre-wrap; }
        .error { background: #f8d7da; color: #721c24; }
        .success { background: #d4edda; color: #155724; }
        .info { background: #e7f3ff; padding: 10px; border-radius: 3px; }
        .user-info { background: #e8f5e8; padding: 15px; border-radius: 5px; margin: 10px 0; }
    </style>
</head>
<body>
    <h1>OAuth 2.0 Client Application</h1>
    
    <div class="info">
        <strong>OAuth 2.0 Authorization Code Flow Demo</strong><br>
        This client will redirect you to the authorization server to login and grant permissions.
    </div>
    
    <div class="section">
        <h2>Authentication Status</h2>
        {% if user_info %}
            <div class="user-info">
                <h3>✅ Authenticated</h3>
                <p><strong>User:</strong> {{ user_info.sub }}</p>
                <p><strong>Email:</strong> {{ user_info.email }}</p>
                <p><strong>Scope:</strong> {{ user_info.scope }}</p>
            </div>
            <button onclick="logout()">Logout</button>
            <button onclick="refreshUserInfo()">Refresh User Info</button>
        {% else %}
            <p>❌ Not authenticated</p>
            <button onclick="startOAuthFlow()">Login with OAuth</button>
        {% endif %}
    </div>
    
    <div class="section">
        <h2>OAuth Flow Steps</h2>
        <ol>
            <li><strong>Authorization Request:</strong> Redirect to authorization server</li>
            <li><strong>User Authentication:</strong> User logs in and grants permissions</li>
            <li><strong>Authorization Response:</strong> Authorization code returned to client</li>
            <li><strong>Token Exchange:</strong> Exchange code for access token</li>
            <li><strong>Resource Access:</strong> Use token to access protected resources</li>
        </ol>
    </div>
    
    <div class="section">
        <h2>Debug Information</h2>
        <button onclick="getTokenInfo()">Show Token Info</button>
        <button onclick="testProtectedResource()">Test Protected Resource</button>
        <div id="debugResponse" class="response"></div>
    </div>

    <script>
        function startOAuthFlow() {
            window.location.href = '/login';
        }
        
        function logout() {
            fetch('/logout', { method: 'POST' })
                .then(() => window.location.reload());
        }
        
        function refreshUserInfo() {
            fetch('/refresh-userinfo', { method: 'POST' })
                .then(() => window.location.reload());
        }
        
        async function getTokenInfo() {
            try {
                const response = await fetch('/token-info');
                const data = await response.json();
                document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('debugResponse').className = 'response success';
            } catch (error) {
                document.getElementById('debugResponse').textContent = 'Error: ' + error.message;
                document.getElementById('debugResponse').className = 'response error';
            }
        }
        
        async function testProtectedResource() {
            try {
                const response = await fetch('/test-resource');
                const data = await response.json();
                document.getElementById('debugResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('debugResponse').className = response.ok ? 'response success' : 'response error';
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
    """Main page showing OAuth flow status"""
    user_info = session.get('user_info')
    return render_template_string(CLIENT_TEMPLATE, user_info=user_info)

@app.route('/login')
def login():
    """Initiate OAuth 2.0 Authorization Code flow"""
    # Generate state parameter for CSRF protection
    state = secrets.token_urlsafe(32)
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    
    # Store in session AND fallback store
    session['oauth_state'] = state
    session.permanent = True
    store_oauth_state(state, client_ip)
    
    # Build authorization URL
    auth_params = {
        'response_type': 'code',
        'client_id': OAUTH_CONFIG['client_id'],
        'redirect_uri': OAUTH_CONFIG['redirect_uri'],
        'scope': OAUTH_CONFIG['scope'],
        'state': state
    }
    
    auth_url = f"{OAUTH_CONFIG['authorization_endpoint']}?{urlencode(auth_params)}"
    return redirect(auth_url)

@app.route('/callback')
def callback():
    """OAuth 2.0 callback endpoint"""
    # Check for errors
    error = request.args.get('error')
    if error:
        return jsonify({'error': error, 'description': request.args.get('error_description')}), 400
    
    # Verify state parameter with enhanced fallback
    received_state = request.args.get('state')
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    stored_state = get_oauth_state(client_ip)
    
    if not received_state:
        return jsonify({'error': 'missing_state', 'debug': 'No state parameter in callback'}), 400
    
    if not stored_state:
        return jsonify({
            'error': 'invalid_state', 
            'debug': 'No stored state in session or fallback store - session expired and no backup',
            'suggestion': 'Clear browser data and try logging in again',
            'session_keys': list(session.keys()),
            'fallback_keys': list(session_store.keys())
        }), 400
    
    if received_state != stored_state:
        return jsonify({
            'error': 'invalid_state',
            'debug': f'State mismatch - received: {received_state[:10]}..., stored: {stored_state[:10]}...',
            'suggestion': 'Possible CSRF attack or session corruption',
            'used_fallback': 'oauth_state' not in session
        }), 400
    
    # Get authorization code
    code = request.args.get('code')
    if not code:
        return jsonify({'error': 'missing_code'}), 400
    
    # Exchange code for access token
    token_data = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': OAUTH_CONFIG['redirect_uri'],
        'client_id': OAUTH_CONFIG['client_id'],
        'client_secret': OAUTH_CONFIG['client_secret']
    }
    
    try:
        response = requests.post(OAUTH_CONFIG['token_endpoint'], data=token_data)
        response.raise_for_status()
        token_info = response.json()
        
        # Store access token
        session['access_token'] = token_info['access_token']
        session['token_type'] = token_info['token_type']
        session['scope'] = token_info['scope']
        
        # Get user info
        headers = {'Authorization': f"Bearer {token_info['access_token']}"}
        userinfo_response = requests.get(OAUTH_CONFIG['userinfo_endpoint'], headers=headers)
        userinfo_response.raise_for_status()
        
        session['user_info'] = userinfo_response.json()
        clear_oauth_state(client_ip)
        
        return redirect('/')
        
    except requests.RequestException as e:
        return jsonify({'error': 'token_exchange_failed', 'details': str(e)}), 500

@app.route('/logout', methods=['POST'])
def logout():
    """Logout and clear session"""
    session.clear()
    return jsonify({'message': 'Logged out successfully'})

@app.route('/refresh-userinfo', methods=['POST'])
def refresh_userinfo():
    """Refresh user info using stored access token"""
    access_token = session.get('access_token')
    if not access_token:
        return jsonify({'error': 'no_access_token'}), 401
    
    try:
        headers = {'Authorization': f"Bearer {access_token}"}
        response = requests.get(OAUTH_CONFIG['userinfo_endpoint'], headers=headers)
        response.raise_for_status()
        
        session['user_info'] = response.json()
        return jsonify({'message': 'User info refreshed'})
        
    except requests.RequestException as e:
        return jsonify({'error': 'refresh_failed', 'details': str(e)}), 500

@app.route('/token-info')
def token_info():
    """Show current token information"""
    return jsonify({
        'access_token': session.get('access_token', 'None')[:10] + '...' if session.get('access_token') else 'None',
        'token_type': session.get('token_type'),
        'scope': session.get('scope'),
        'has_user_info': bool(session.get('user_info'))
    })

@app.route('/test-resource')
def test_resource():
    """Test accessing a protected resource"""
    access_token = session.get('access_token')
    if not access_token:
        return jsonify({'error': 'no_access_token'}), 401
    
    try:
        headers = {'Authorization': f"Bearer {access_token}"}
        response = requests.get(OAUTH_CONFIG['userinfo_endpoint'], headers=headers)
        
        if response.status_code == 401:
            return jsonify({'error': 'token_expired_or_invalid'}), 401
        
        response.raise_for_status()
        return jsonify({
            'status': 'success',
            'message': 'Successfully accessed protected resource',
            'data': response.json()
        })
        
    except requests.RequestException as e:
        return jsonify({'error': 'resource_access_failed', 'details': str(e)}), 500

@app.route('/debug-session')
def debug_session():
    """Debug session state for troubleshooting"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    return jsonify({
        'session_keys': list(session.keys()),
        'has_oauth_state': 'oauth_state' in session,
        'oauth_state_length': len(session.get('oauth_state', '')) if session.get('oauth_state') else 0,
        'has_access_token': 'access_token' in session,
        'has_user_info': 'user_info' in session,
        'session_id': session.get('_id', 'No session ID'),
        'client_ip': client_ip,
        'fallback_store_keys': list(session_store.keys()),
        'fallback_has_state': f"{client_ip}_oauth_state" in session_store,
        'session_permanent': session.permanent
    })

if __name__ == '__main__':
    print("OAuth 2.0 Client running on http://localhost:3002")
    print("Make sure the authorization server is running on http://localhost:3000")
    app.run(debug=True, port=3002)