"""
Real-World SPA + API Backend
Complete example with OIDC authentication, CORS, error handling, and security best practices.
"""

from flask import Flask, request, jsonify, session
from flask_cors import CORS
import requests
import jwt
import time
import secrets
from functools import wraps
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev-secret-key')

# CORS configuration for SPA
CORS(app, 
     origins=['http://localhost:3007'],  # SPA origin
     supports_credentials=True,
     allow_headers=['Content-Type', 'Authorization'])

# OIDC Configuration
OIDC_CONFIG = {
    'issuer': 'http://localhost:3000',
    'jwks_uri': 'http://localhost:3000/jwks',
    'userinfo_endpoint': 'http://localhost:3000/userinfo',
    'client_id': 'spa-demo'
}

# Cache for JWKS
jwks_cache = {'keys': None, 'expires_at': 0}

def get_jwks():
    """Get JWKS with caching"""
    now = time.time()
    if jwks_cache['keys'] is None or now > jwks_cache['expires_at']:
        try:
            response = requests.get(OIDC_CONFIG['jwks_uri'])
            response.raise_for_status()
            jwks_cache['keys'] = response.json()
            jwks_cache['expires_at'] = now + 3600  # Cache for 1 hour
        except Exception as e:
            app.logger.error(f"Failed to fetch JWKS: {e}")
            return None
    return jwks_cache['keys']

def validate_jwt_token(token):
    """Validate JWT access token"""
    try:
        # Get JWKS
        jwks = get_jwks()
        if not jwks:
            return False, "JWKS not available"
        
        # Decode header to get key ID
        header = jwt.get_unverified_header(token)
        kid = header.get('kid')
        
        # Find matching key
        key = None
        for jwk_key in jwks['keys']:
            if jwk_key.get('kid') == kid:
                key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk_key)
                break
        
        if not key:
            return False, "Key not found"
        
        # Verify token
        payload = jwt.decode(
            token,
            key,
            algorithms=['RS256'],
            audience=OIDC_CONFIG['client_id'],
            issuer=OIDC_CONFIG['issuer']
        )
        
        return True, payload
        
    except jwt.ExpiredSignatureError:
        return False, "Token expired"
    except jwt.InvalidTokenError as e:
        return False, str(e)
    except Exception as e:
        app.logger.error(f"Token validation error: {e}")
        return False, "Validation error"

def require_auth(f):
    """Authentication decorator"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid authorization header'}), 401
        
        token = auth_header[7:]  # Remove 'Bearer ' prefix
        valid, result = validate_jwt_token(token)
        
        if not valid:
            return jsonify({'error': 'Invalid token', 'details': result}), 401
        
        # Add user info to request context
        request.user = result
        return f(*args, **kwargs)
    
    return decorated

def require_scope(required_scope):
    """Scope-based authorization decorator"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user_scopes = request.user.get('scope', '').split()
            if required_scope not in user_scopes:
                return jsonify({
                    'error': 'insufficient_scope',
                    'required': required_scope,
                    'available': user_scopes
                }), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

# Simulated database
users_db = {
    'alice_123': {
        'name': 'Alice Smith',
        'email': 'alice@example.com',
        'role': 'admin',
        'department': 'Engineering',
        'created_at': '2024-01-15',
        'preferences': {'theme': 'dark', 'notifications': True}
    },
    'bob_456': {
        'name': 'Bob Johnson',
        'email': 'bob@example.com',
        'role': 'user',
        'department': 'Sales',
        'created_at': '2024-02-01',
        'preferences': {'theme': 'light', 'notifications': False}
    }
}

documents_db = [
    {'id': 1, 'title': 'Q4 Financial Report', 'owner': 'alice_123', 'confidential': True},
    {'id': 2, 'title': 'Marketing Strategy', 'owner': 'bob_456', 'confidential': False},
    {'id': 3, 'title': 'Product Roadmap', 'owner': 'alice_123', 'confidential': True},
    {'id': 4, 'title': 'Team Meeting Notes', 'owner': 'bob_456', 'confidential': False}
]

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': time.time()})

@app.route('/api/profile')
@require_auth
def get_profile():
    """Get user profile"""
    user_id = request.user.get('sub')
    user_data = users_db.get(user_id)
    
    if not user_data:
        return jsonify({'error': 'User not found'}), 404
    
    profile = {
        **user_data,
        'id': user_id,
        'scopes': request.user.get('scope', '').split(),
        'token_claims': {
            'iss': request.user.get('iss'),
            'aud': request.user.get('aud'),
            'exp': request.user.get('exp'),
            'iat': request.user.get('iat')
        }
    }
    
    return jsonify(profile)

@app.route('/api/profile', methods=['PUT'])
@require_auth
@require_scope('profile:write')
def update_profile():
    """Update user profile"""
    user_id = request.user.get('sub')
    if user_id not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # Only allow updating certain fields
    allowed_fields = ['preferences']
    updates = {k: v for k, v in data.items() if k in allowed_fields}
    
    if updates:
        users_db[user_id].update(updates)
        return jsonify({'message': 'Profile updated', 'updated_fields': list(updates.keys())})
    else:
        return jsonify({'error': 'No valid fields to update'}), 400

@app.route('/api/documents')
@require_auth
def get_documents():
    """Get documents (filtered by permissions)"""
    user_id = request.user.get('sub')
    user_role = users_db.get(user_id, {}).get('role', 'user')
    
    # Filter documents based on role
    if user_role == 'admin':
        # Admins can see all documents
        visible_docs = documents_db
    else:
        # Regular users can only see non-confidential docs or their own
        visible_docs = [
            doc for doc in documents_db 
            if not doc['confidential'] or doc['owner'] == user_id
        ]
    
    return jsonify({
        'documents': visible_docs,
        'user_role': user_role,
        'total_count': len(visible_docs)
    })

@app.route('/api/documents', methods=['POST'])
@require_auth
@require_scope('documents:write')
def create_document():
    """Create new document"""
    user_id = request.user.get('sub')
    data = request.get_json()
    
    if not data or 'title' not in data:
        return jsonify({'error': 'Title is required'}), 400
    
    new_doc = {
        'id': max([doc['id'] for doc in documents_db]) + 1,
        'title': data['title'],
        'owner': user_id,
        'confidential': data.get('confidential', False)
    }
    
    documents_db.append(new_doc)
    
    return jsonify({
        'message': 'Document created',
        'document': new_doc
    }), 201

@app.route('/api/admin/users')
@require_auth
def get_all_users():
    """Admin endpoint - get all users"""
    user_id = request.user.get('sub')
    user_role = users_db.get(user_id, {}).get('role', 'user')
    
    if user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    
    all_users = [
        {**user_data, 'id': uid} 
        for uid, user_data in users_db.items()
    ]
    
    return jsonify({
        'users': all_users,
        'total_count': len(all_users)
    })

@app.route('/api/admin/stats')
@require_auth
@require_scope('admin')
def get_admin_stats():
    """Admin endpoint - system statistics"""
    user_id = request.user.get('sub')
    user_role = users_db.get(user_id, {}).get('role', 'user')
    
    if user_role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    
    stats = {
        'total_users': len(users_db),
        'total_documents': len(documents_db),
        'confidential_docs': len([d for d in documents_db if d['confidential']]),
        'active_sessions': 1,  # Simplified
        'server_uptime': time.time(),
        'jwks_cache_expires': jwks_cache['expires_at'] - time.time()
    }
    
    return jsonify(stats)

@app.route('/api/external-data')
@require_auth
def get_external_data():
    """Example of calling external service with user's token"""
    # Forward user's token to external service
    auth_header = request.headers.get('Authorization')
    
    try:
        # Simulate calling external API with user's token
        external_response = {
            'data': 'External service data',
            'user_id': request.user.get('sub'),
            'timestamp': time.time(),
            'source': 'external-api'
        }
        
        return jsonify({
            'external_data': external_response,
            'note': 'This would be real external API call in production'
        })
        
    except Exception as e:
        return jsonify({
            'error': 'External service call failed',
            'details': str(e)
        }), 502

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    app.logger.error(f"Internal error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

# CORS preflight handling
@app.before_request
def handle_preflight():
    if request.method == 'OPTIONS':
        response = jsonify({'message': 'OK'})
        response.headers.add('Access-Control-Allow-Origin', 'http://localhost:3007')
        response.headers.add('Access-Control-Allow-Headers', 'Content-Type,Authorization')
        response.headers.add('Access-Control-Allow-Methods', 'GET,PUT,POST,DELETE,OPTIONS')
        response.headers.add('Access-Control-Allow-Credentials', 'true')
        return response

if __name__ == '__main__':
    print("🌐 SPA API Backend running on http://localhost:3008")
    print("📱 Expected SPA frontend on http://localhost:3007")
    print("🔑 Requires OIDC provider on http://localhost:3000")
    print("\nAvailable endpoints:")
    print("  GET  /api/profile       - User profile")
    print("  PUT  /api/profile       - Update profile")
    print("  GET  /api/documents     - User documents")
    print("  POST /api/documents     - Create document")
    print("  GET  /api/admin/users   - Admin: all users")
    print("  GET  /api/admin/stats   - Admin: statistics")
    
    app.run(debug=True, port=3008)