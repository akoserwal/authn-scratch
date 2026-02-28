"""
Service Account Authentication Server
Implements OAuth 2.0 Client Credentials Grant and JWT Bearer assertion flows
for machine-to-machine authentication.
"""

from flask import Flask, request, jsonify, render_template_string
import secrets
import time
import jwt
from datetime import datetime, timedelta
from jwcrypto import jwk
import json
import hashlib

app = Flask(__name__)

# Generate RSA key pair for JWT validation
server_key = jwk.JWK.generate(kty='RSA', size=2048)
server_private_pem = server_key.export_to_pem(private_key=True, password=None)
server_public_pem = server_key.export_to_pem(private_key=False)

# Service account clients (confidential clients)
service_accounts = {
    'api-service': {
        'client_secret': 'api-service-secret-12345',
        'name': 'API Gateway Service',
        'scopes': ['read', 'write', 'admin'],
        'client_type': 'confidential',
        'grant_types': ['client_credentials']
    },
    'data-processor': {
        'client_secret': 'data-processor-secret-67890',
        'name': 'Data Processing Service',
        'scopes': ['read', 'process'],
        'client_type': 'confidential',
        'grant_types': ['client_credentials']
    },
    'reporting-service': {
        'client_secret': 'reporting-secret-abcde',
        'name': 'Reporting Service',
        'scopes': ['read'],
        'client_type': 'confidential',
        'grant_types': ['client_credentials']
    },
    'jwt-service': {
        # No client secret - uses JWT assertion
        'name': 'JWT Service Account',
        'scopes': ['read', 'write'],
        'client_type': 'jwt_bearer',
        'grant_types': ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
        'public_key': server_public_pem.decode()  # In practice, would be client's public key
    }
}

# Resource scopes and permissions
scopes_permissions = {
    'read': ['GET /api/users', 'GET /api/data'],
    'write': ['POST /api/data', 'PUT /api/data'],
    'process': ['POST /api/process', 'GET /api/jobs'],
    'admin': ['DELETE /api/users', 'POST /api/admin']
}

# Active access tokens
access_tokens = {}

def validate_client_credentials(client_id, client_secret):
    """Validate client credentials"""
    if client_id not in service_accounts:
        return False
    
    client = service_accounts[client_id]
    return (client.get('client_type') == 'confidential' and 
            client.get('client_secret') == client_secret)

def validate_jwt_assertion(assertion, client_id):
    """Validate JWT bearer assertion"""
    try:
        if client_id not in service_accounts:
            return False, "Unknown client"
        
        client = service_accounts[client_id]
        if client.get('client_type') != 'jwt_bearer':
            return False, "Client not configured for JWT bearer"
        
        # In practice, you'd get the client's public key from their registration
        # For JWT verification, we need the public key, not private key
        public_key = server_public_pem.decode()  # Using server public key for demo
        
        # Decode and validate JWT
        payload = jwt.decode(
            assertion,
            public_key,
            algorithms=['RS256'],
            audience='http://localhost:3006/token',
            issuer=client_id
        )
        
        # Additional validations
        now = time.time()
        if payload.get('exp', 0) < now:
            return False, "Token expired"
        
        if payload.get('sub') != client_id:
            return False, "Invalid subject"
        
        return True, payload
        
    except jwt.InvalidTokenError as e:
        return False, str(e)

@app.route('/')
def index():
    """Service account demo page"""
    return render_template_string('''
<!DOCTYPE html>
<html>
<head>
    <title>Service Account Authentication</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 1000px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        button { padding: 8px 16px; margin: 5px; background: #007bff; color: white; border: none; border-radius: 3px; cursor: pointer; }
        .code { background: #f8f9fa; padding: 10px; border-radius: 3px; font-family: monospace; white-space: pre-wrap; }
        .response { background: #e8f5e8; padding: 10px; border-radius: 3px; font-family: monospace; white-space: pre-wrap; }
        .error { background: #f8d7da; color: #721c24; }
        table { width: 100%; border-collapse: collapse; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <h1>Service Account Authentication Server</h1>
    
    <div class="section">
        <h2>Registered Service Accounts</h2>
        <table>
            <tr>
                <th>Client ID</th>
                <th>Name</th>
                <th>Type</th>
                <th>Scopes</th>
                <th>Grant Types</th>
            </tr>
            {% for client_id, client in service_accounts.items() %}
            <tr>
                <td>{{ client_id }}</td>
                <td>{{ client.name }}</td>
                <td>{{ client.client_type }}</td>
                <td>{{ ', '.join(client.scopes) }}</td>
                <td>{{ ', '.join(client.grant_types) }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    
    <div class="grid">
        <div class="section">
            <h2>Client Credentials Flow</h2>
            <p>Traditional service account authentication with client secret.</p>
            
            <h4>Example Request:</h4>
            <div class="code">POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_id=api-service&
client_secret=api-service-secret-12345&
scope=read+write</div>
            
            <button onclick="testClientCredentials()">Test Client Credentials</button>
            <div id="clientCredsResponse" class="response"></div>
        </div>
        
        <div class="section">
            <h2>JWT Bearer Assertion</h2>
            <p>Service account authentication using signed JWT assertions.</p>
            
            <h4>Example Request:</h4>
            <div class="code">POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&
assertion=[signed-jwt]</div>
            
            <button onclick="testJWTBearer()">Test JWT Bearer</button>
            <div id="jwtBearerResponse" class="response"></div>
        </div>
    </div>
    
    <div class="section">
        <h2>Resource Access Testing</h2>
        <button onclick="testProtectedResource()">Test Protected Resource</button>
        <button onclick="getServerStatus()">Get Server Status</button>
        <div id="resourceResponse" class="response"></div>
    </div>

    <script>
        let currentToken = null;
        
        async function testClientCredentials() {
            try {
                const response = await fetch('/token', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        grant_type: 'client_credentials',
                        client_id: 'api-service',
                        client_secret: 'api-service-secret-12345',
                        scope: 'read write'
                    })
                });
                
                const data = await response.json();
                document.getElementById('clientCredsResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('clientCredsResponse').className = response.ok ? 'response' : 'response error';
                
                if (data.access_token) {
                    currentToken = data.access_token;
                }
            } catch (error) {
                document.getElementById('clientCredsResponse').textContent = 'Error: ' + error.message;
                document.getElementById('clientCredsResponse').className = 'response error';
            }
        }
        
        async function testJWTBearer() {
            try {
                // First generate a JWT assertion
                const jwtResponse = await fetch('/generate-jwt-assertion?client_id=jwt-service');
                const jwtData = await jwtResponse.json();
                
                if (!jwtData.assertion) {
                    document.getElementById('jwtBearerResponse').textContent = 'Failed to generate JWT: ' + JSON.stringify(jwtData);
                    return;
                }
                
                // Use JWT assertion for token request
                const response = await fetch('/token', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                        assertion: jwtData.assertion
                    })
                });
                
                const data = await response.json();
                document.getElementById('jwtBearerResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('jwtBearerResponse').className = response.ok ? 'response' : 'response error';
                
                if (data.access_token) {
                    currentToken = data.access_token;
                }
            } catch (error) {
                document.getElementById('jwtBearerResponse').textContent = 'Error: ' + error.message;
                document.getElementById('jwtBearerResponse').className = 'response error';
            }
        }
        
        async function testProtectedResource() {
            if (!currentToken) {
                document.getElementById('resourceResponse').textContent = 'No access token. Get a token first.';
                document.getElementById('resourceResponse').className = 'response error';
                return;
            }
            
            try {
                const response = await fetch('/api/protected', {
                    headers: { 'Authorization': 'Bearer ' + currentToken }
                });
                
                const data = await response.json();
                document.getElementById('resourceResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('resourceResponse').className = response.ok ? 'response' : 'response error';
            } catch (error) {
                document.getElementById('resourceResponse').textContent = 'Error: ' + error.message;
                document.getElementById('resourceResponse').className = 'response error';
            }
        }
        
        async function getServerStatus() {
            try {
                const response = await fetch('/debug');
                const data = await response.json();
                document.getElementById('resourceResponse').textContent = JSON.stringify(data, null, 2);
                document.getElementById('resourceResponse').className = 'response';
            } catch (error) {
                document.getElementById('resourceResponse').textContent = 'Error: ' + error.message;
                document.getElementById('resourceResponse').className = 'response error';
            }
        }
    </script>
</body>
</html>
    ''', service_accounts=service_accounts)

@app.route('/token', methods=['POST'])
def token():
    """OAuth 2.0 Token Endpoint supporting multiple grant types"""
    grant_type = request.form.get('grant_type')
    
    if grant_type == 'client_credentials':
        return handle_client_credentials()
    elif grant_type == 'urn:ietf:params:oauth:grant-type:jwt-bearer':
        return handle_jwt_bearer()
    else:
        return jsonify({'error': 'unsupported_grant_type'}), 400

def handle_client_credentials():
    """Handle Client Credentials Grant"""
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    scope = request.form.get('scope', '').split()
    
    # Validate client credentials
    if not validate_client_credentials(client_id, client_secret):
        return jsonify({'error': 'invalid_client'}), 401
    
    client = service_accounts[client_id]
    
    # Validate requested scopes
    allowed_scopes = client.get('scopes', [])
    if scope and not all(s in allowed_scopes for s in scope):
        return jsonify({'error': 'invalid_scope'}), 400
    
    # Use requested scopes or default to all allowed scopes
    granted_scopes = scope if scope else allowed_scopes
    
    # Generate access token
    access_token = secrets.token_urlsafe(32)
    access_tokens[access_token] = {
        'client_id': client_id,
        'scope': granted_scopes,
        'token_type': 'client_credentials',
        'expires_at': time.time() + 3600,  # 1 hour
        'permissions': []
    }
    
    # Add permissions based on scopes
    for scope_name in granted_scopes:
        if scope_name in scopes_permissions:
            access_tokens[access_token]['permissions'].extend(scopes_permissions[scope_name])
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
        'scope': ' '.join(granted_scopes)
    })

def handle_jwt_bearer():
    """Handle JWT Bearer Assertion Grant"""
    assertion = request.form.get('assertion')
    scope = request.form.get('scope', '').split()
    
    if not assertion:
        return jsonify({'error': 'invalid_request', 'error_description': 'assertion required'}), 400
    
    # Decode JWT to get client_id
    try:
        unverified = jwt.decode(assertion, options={"verify_signature": False})
        client_id = unverified.get('iss')  # Issuer should be client_id
    except jwt.InvalidTokenError:
        return jsonify({'error': 'invalid_grant', 'error_description': 'invalid JWT'}), 400
    
    # Validate JWT assertion
    valid, error_or_payload = validate_jwt_assertion(assertion, client_id)
    if not valid:
        return jsonify({'error': 'invalid_grant', 'error_description': error_or_payload}), 400
    
    client = service_accounts[client_id]
    
    # Validate scopes
    allowed_scopes = client.get('scopes', [])
    if scope and not all(s in allowed_scopes for s in scope):
        return jsonify({'error': 'invalid_scope'}), 400
    
    granted_scopes = scope if scope else allowed_scopes
    
    # Generate access token
    access_token = secrets.token_urlsafe(32)
    access_tokens[access_token] = {
        'client_id': client_id,
        'scope': granted_scopes,
        'token_type': 'jwt_bearer',
        'expires_at': time.time() + 3600,
        'permissions': []
    }
    
    # Add permissions
    for scope_name in granted_scopes:
        if scope_name in scopes_permissions:
            access_tokens[access_token]['permissions'].extend(scopes_permissions[scope_name])
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': 3600,
        'scope': ' '.join(granted_scopes)
    })

@app.route('/generate-jwt-assertion')
def generate_jwt_assertion():
    """Generate a JWT assertion for testing (normally done by client)"""
    client_id = request.args.get('client_id', 'jwt-service')
    
    if client_id not in service_accounts:
        return jsonify({'error': 'unknown_client'}), 400
    
    now = int(time.time())
    claims = {
        'iss': client_id,  # Issuer (client_id)
        'sub': client_id,  # Subject (client_id)
        'aud': 'http://localhost:3006/token',  # Audience (token endpoint)
        'exp': now + 300,  # Expires in 5 minutes
        'iat': now,        # Issued at
        'jti': secrets.token_urlsafe(16)  # JWT ID
    }
    
    # Sign with private key (client would use their own key)
    assertion = jwt.encode(claims, server_private_pem, algorithm='RS256')
    
    return jsonify({
        'assertion': assertion,
        'claims': claims,
        'note': 'This JWT assertion can be used for authentication'
    })

@app.route('/api/protected')
def protected_resource():
    """Example protected resource"""
    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'invalid_token'}), 401
    
    token = auth_header[7:]
    
    if token not in access_tokens:
        return jsonify({'error': 'invalid_token'}), 401
    
    token_data = access_tokens[token]
    
    # Check expiration
    if time.time() > token_data['expires_at']:
        del access_tokens[token]
        return jsonify({'error': 'token_expired'}), 401
    
    return jsonify({
        'message': 'Successfully accessed protected resource',
        'client_id': token_data['client_id'],
        'scopes': token_data['scope'],
        'token_type': token_data['token_type'],
        'permissions': token_data['permissions'],
        'expires_in': int(token_data['expires_at'] - time.time())
    })

@app.route('/introspect', methods=['POST'])
def introspect():
    """Token introspection endpoint (RFC 7662)"""
    token = request.form.get('token')
    
    if not token or token not in access_tokens:
        return jsonify({'active': False})
    
    token_data = access_tokens[token]
    
    if time.time() > token_data['expires_at']:
        del access_tokens[token]
        return jsonify({'active': False})
    
    return jsonify({
        'active': True,
        'client_id': token_data['client_id'],
        'scope': ' '.join(token_data['scope']),
        'token_type': token_data['token_type'],
        'exp': int(token_data['expires_at']),
        'permissions': token_data['permissions']
    })

@app.route('/debug')
def debug():
    """Debug endpoint"""
    return jsonify({
        'service_accounts': list(service_accounts.keys()),
        'active_tokens': len(access_tokens),
        'supported_grant_types': [
            'client_credentials',
            'urn:ietf:params:oauth:grant-type:jwt-bearer'
        ],
        'available_scopes': list(scopes_permissions.keys()),
        'server_public_key': server_public_pem.decode()[:200] + '...'
    })

@app.route('/.well-known/oauth-authorization-server')
def oauth_metadata():
    """OAuth 2.0 Authorization Server Metadata"""
    base_url = request.host_url.rstrip('/')
    
    return jsonify({
        'issuer': base_url,
        'token_endpoint': f'{base_url}/token',
        'introspection_endpoint': f'{base_url}/introspect',
        'grant_types_supported': [
            'client_credentials',
            'urn:ietf:params:oauth:grant-type:jwt-bearer'
        ],
        'token_endpoint_auth_methods_supported': [
            'client_secret_post',
            'private_key_jwt'
        ],
        'scopes_supported': list(scopes_permissions.keys())
    })

if __name__ == '__main__':
    print("Service Account Authentication Server running on http://localhost:3006")
    print("Supported grant types: client_credentials, jwt-bearer")
    print("Demo page: http://localhost:3006/")
    app.run(debug=True, port=3006)