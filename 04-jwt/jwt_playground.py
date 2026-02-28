"""
JWT (JSON Web Token) Learning Playground
Interactive environment to create, decode, and validate JWTs.
"""

from flask import Flask, request, jsonify, render_template_string
import jwt
import json
import time
import secrets
from datetime import datetime, timedelta
from jwcrypto import jwk
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)

# Generate different types of keys for demonstration
hmac_secret = secrets.token_urlsafe(32)

# RSA key pair
rsa_key = jwk.JWK.generate(kty='RSA', size=2048)
rsa_private_pem = rsa_key.export_to_pem(private_key=True, password=None)
rsa_public_pem = rsa_key.export_to_pem(private_key=False)

# EC key pair
ec_key = jwk.JWK.generate(kty='EC', curve='P-256')
ec_private_pem = ec_key.export_to_pem(private_key=True, password=None)
ec_public_pem = ec_key.export_to_pem(private_key=False)

JWT_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>JWT Learning Playground</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 1200px; margin: 0 auto; padding: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        button { padding: 8px 16px; margin: 5px; background: #007bff; color: white; border: none; border-radius: 3px; cursor: pointer; }
        button:hover { background: #0056b3; }
        button.danger { background: #dc3545; }
        button.success { background: #28a745; }
        textarea { width: 100%; height: 120px; padding: 10px; border: 1px solid #ddd; border-radius: 3px; font-family: monospace; }
        .jwt-display { background: #f8f9fa; padding: 10px; border-radius: 3px; font-family: monospace; word-break: break-all; margin: 10px 0; }
        .jwt-part { padding: 5px; margin: 2px 0; border-radius: 3px; }
        .jwt-header { background: #ffcccc; }
        .jwt-payload { background: #ccffcc; }
        .jwt-signature { background: #ccccff; }
        .response { background: #f8f9fa; padding: 10px; margin: 10px 0; border-radius: 3px; white-space: pre-wrap; font-family: monospace; font-size: 12px; }
        .error { background: #f8d7da; color: #721c24; }
        .success-bg { background: #d4edda; color: #155724; }
        select { padding: 5px; margin: 5px; }
        input { padding: 5px; margin: 5px; border: 1px solid #ddd; border-radius: 3px; }
        .info { background: #e7f3ff; padding: 10px; border-radius: 3px; margin: 10px 0; }
        .key-display { font-family: monospace; font-size: 10px; background: #f8f9fa; padding: 10px; border-radius: 3px; word-break: break-all; }
    </style>
</head>
<body>
    <h1>JWT Learning Playground</h1>
    
    <div class="info">
        <strong>JWT Structure:</strong> Header.Payload.Signature (Base64URL encoded)<br>
        <strong>Purpose:</strong> Securely transmit information between parties as a JSON object
    </div>
    
    <div class="grid">
        <div>
            <div class="section">
                <h2>Create JWT</h2>
                
                <h4>Algorithm:</h4>
                <select id="algorithm">
                    <option value="HS256">HS256 (HMAC SHA-256)</option>
                    <option value="HS384">HS384 (HMAC SHA-384)</option>
                    <option value="HS512">HS512 (HMAC SHA-512)</option>
                    <option value="RS256">RS256 (RSA SHA-256)</option>
                    <option value="ES256">ES256 (ECDSA SHA-256)</option>
                </select>
                
                <h4>Headers (JSON):</h4>
                <textarea id="headers">{"typ": "JWT", "alg": "HS256"}</textarea>
                
                <h4>Payload (JSON):</h4>
                <textarea id="payload">{
  "sub": "1234567890",
  "name": "John Doe",
  "iat": 1516239022,
  "exp": 1516242622,
  "aud": "my-app",
  "iss": "jwt-playground"
}</textarea>
                
                <button onclick="createJWT()">Create JWT</button>
                <button onclick="createWithCurrentTime()" class="success">Create with Current Time</button>
                
                <h4>Generated JWT:</h4>
                <div id="generatedJWT" class="jwt-display"></div>
            </div>
        </div>
        
        <div>
            <div class="section">
                <h2>Decode & Validate JWT</h2>
                
                <h4>JWT Token:</h4>
                <textarea id="jwtToken" placeholder="Paste JWT here..."></textarea>
                
                <button onclick="decodeJWT()">Decode JWT</button>
                <button onclick="validateJWT()" class="success">Validate JWT</button>
                <button onclick="validateWithClaims()" class="danger">Validate with Claims</button>
                
                <h4>Decoded Parts:</h4>
                <div id="decodedResult"></div>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>JWT Analysis & Security</h2>
        <div class="grid">
            <div>
                <h4>Common Vulnerabilities:</h4>
                <button onclick="testAlgNone()">Test "alg: none" Attack</button>
                <button onclick="testKeyConfusion()">Test RS256/HS256 Confusion</button>
                <button onclick="testExpiredToken()">Test Expired Token</button>
                <button onclick="testWrongAudience()">Test Wrong Audience</button>
            </div>
            <div>
                <h4>Token Information:</h4>
                <button onclick="showTokenInfo()">Analyze Current Token</button>
                <button onclick="showKeys()">Show Signing Keys</button>
                <button onclick="generateTokens()">Generate Sample Tokens</button>
            </div>
        </div>
        <div id="analysisResult" class="response"></div>
    </div>
    
    <div class="section">
        <h2>Learning Notes</h2>
        <div class="grid">
            <div>
                <h4>JWT Structure:</h4>
                <ul>
                    <li><span class="jwt-header">Header:</span> Algorithm and token type</li>
                    <li><span class="jwt-payload">Payload:</span> Claims (statements about entity)</li>
                    <li><span class="jwt-signature">Signature:</span> Verification of integrity</li>
                </ul>
                
                <h4>Common Algorithms:</h4>
                <ul>
                    <li><strong>HS256/384/512:</strong> HMAC with SHA (symmetric)</li>
                    <li><strong>RS256/384/512:</strong> RSA with SHA (asymmetric)</li>
                    <li><strong>ES256/384/512:</strong> ECDSA with SHA (asymmetric)</li>
                </ul>
            </div>
            <div>
                <h4>Standard Claims:</h4>
                <ul>
                    <li><strong>iss:</strong> Issuer</li>
                    <li><strong>sub:</strong> Subject</li>
                    <li><strong>aud:</strong> Audience</li>
                    <li><strong>exp:</strong> Expiration time</li>
                    <li><strong>iat:</strong> Issued at</li>
                    <li><strong>nbf:</strong> Not before</li>
                    <li><strong>jti:</strong> JWT ID</li>
                </ul>
                
                <h4>Security Rules:</h4>
                <ul>
                    <li>Always validate signature</li>
                    <li>Check expiration (exp)</li>
                    <li>Validate audience (aud)</li>
                    <li>Verify issuer (iss)</li>
                    <li>Use appropriate algorithm</li>
                </ul>
            </div>
        </div>
    </div>

    <script>
        let currentJWT = '';
        
        async function createJWT() {
            const algorithm = document.getElementById('algorithm').value;
            const headers = document.getElementById('headers').value;
            const payload = document.getElementById('payload').value;
            
            try {
                const response = await fetch('/create-jwt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ algorithm, headers, payload })
                });
                
                const result = await response.json();
                if (result.jwt) {
                    currentJWT = result.jwt;
                    displayJWT(result.jwt);
                    document.getElementById('jwtToken').value = result.jwt;
                } else {
                    document.getElementById('generatedJWT').innerHTML = 
                        '<div class="error">Error: ' + (result.error || 'Unknown error') + '</div>';
                }
            } catch (error) {
                document.getElementById('generatedJWT').innerHTML = 
                    '<div class="error">Error: ' + error.message + '</div>';
            }
        }
        
        function createWithCurrentTime() {
            const now = Math.floor(Date.now() / 1000);
            const payload = {
                sub: "demo-user",
                name: "Demo User",
                iat: now,
                exp: now + 3600,
                aud: "jwt-playground",
                iss: "jwt-learning-lab"
            };
            document.getElementById('payload').value = JSON.stringify(payload, null, 2);
            createJWT();
        }
        
        function displayJWT(jwt) {
            const parts = jwt.split('.');
            const html = `
                <div class="jwt-part jwt-header">Header: ${parts[0]}</div>
                <div class="jwt-part jwt-payload">Payload: ${parts[1]}</div>
                <div class="jwt-part jwt-signature">Signature: ${parts[2]}</div>
                <br><strong>Full JWT:</strong><br>${jwt}
            `;
            document.getElementById('generatedJWT').innerHTML = html;
        }
        
        async function decodeJWT() {
            const jwt = document.getElementById('jwtToken').value;
            if (!jwt) {
                alert('Please enter a JWT token');
                return;
            }
            
            try {
                const response = await fetch('/decode-jwt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ jwt })
                });
                
                const result = await response.json();
                displayDecoded(result);
            } catch (error) {
                document.getElementById('decodedResult').innerHTML = 
                    '<div class="error">Error: ' + error.message + '</div>';
            }
        }
        
        async function validateJWT() {
            const jwt = document.getElementById('jwtToken').value;
            const response = await fetch('/validate-jwt', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ jwt })
            });
            const result = await response.json();
            displayValidation(result);
        }
        
        async function validateWithClaims() {
            const jwt = document.getElementById('jwtToken').value;
            const response = await fetch('/validate-jwt-claims', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ jwt })
            });
            const result = await response.json();
            displayValidation(result);
        }
        
        function displayDecoded(result) {
            if (result.error) {
                document.getElementById('decodedResult').innerHTML = 
                    '<div class="error">Error: ' + result.error + '</div>';
                return;
            }
            
            const html = `
                <div class="jwt-part jwt-header">
                    <strong>Header:</strong><br>
                    <pre>${JSON.stringify(result.header, null, 2)}</pre>
                </div>
                <div class="jwt-part jwt-payload">
                    <strong>Payload:</strong><br>
                    <pre>${JSON.stringify(result.payload, null, 2)}</pre>
                </div>
                <div class="jwt-part">
                    <strong>Signature:</strong> ${result.signature}
                </div>
            `;
            document.getElementById('decodedResult').innerHTML = html;
        }
        
        function displayValidation(result) {
            const className = result.valid ? 'success-bg' : 'error';
            document.getElementById('analysisResult').innerHTML = 
                `<div class="${className}">${JSON.stringify(result, null, 2)}</div>`;
        }
        
        async function testAlgNone() {
            const response = await fetch('/test-alg-none');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function testKeyConfusion() {
            const response = await fetch('/test-key-confusion');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function testExpiredToken() {
            const response = await fetch('/test-expired');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function testWrongAudience() {
            const response = await fetch('/test-wrong-audience');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function showTokenInfo() {
            const jwt = document.getElementById('jwtToken').value;
            if (!jwt) {
                alert('Please enter a JWT token first');
                return;
            }
            
            const response = await fetch('/analyze-token', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ jwt })
            });
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function showKeys() {
            const response = await fetch('/show-keys');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
        
        async function generateTokens() {
            const response = await fetch('/generate-samples');
            const result = await response.json();
            document.getElementById('analysisResult').innerHTML = 
                '<div class="response">' + JSON.stringify(result, null, 2) + '</div>';
        }
    </script>
</body>
</html>
'''

def get_signing_key(algorithm):
    """Get the appropriate signing key for algorithm"""
    if algorithm.startswith('HS'):
        return hmac_secret
    elif algorithm.startswith('RS'):
        return rsa_private_pem
    elif algorithm.startswith('ES'):
        return ec_private_pem
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

def get_verifying_key(algorithm):
    """Get the appropriate verifying key for algorithm"""
    if algorithm.startswith('HS'):
        return hmac_secret
    elif algorithm.startswith('RS'):
        return rsa_public_pem
    elif algorithm.startswith('ES'):
        return ec_public_pem
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

@app.route('/')
def index():
    return render_template_string(JWT_TEMPLATE)

@app.route('/create-jwt', methods=['POST'])
def create_jwt():
    """Create a JWT with specified parameters"""
    try:
        data = request.get_json()
        algorithm = data['algorithm']
        headers_str = data['headers']
        payload_str = data['payload']
        
        # Parse JSON
        headers = json.loads(headers_str)
        payload = json.loads(payload_str)
        
        # Ensure algorithm matches
        headers['alg'] = algorithm
        
        # Get signing key
        signing_key = get_signing_key(algorithm)
        
        # Create JWT
        token = jwt.encode(payload, signing_key, algorithm=algorithm, headers=headers)
        
        return jsonify({'jwt': token})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/decode-jwt', methods=['POST'])
def decode_jwt():
    """Decode JWT without verification"""
    try:
        data = request.get_json()
        token = data['jwt']
        
        # Decode without verification
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, options={"verify_signature": False})
        
        # Get signature part
        signature = token.split('.')[2]
        
        return jsonify({
            'header': header,
            'payload': payload,
            'signature': signature
        })
        
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/validate-jwt', methods=['POST'])
def validate_jwt():
    """Validate JWT signature only"""
    try:
        data = request.get_json()
        token = data['jwt']
        
        # Get algorithm from header
        header = jwt.get_unverified_header(token)
        algorithm = header.get('alg')
        
        if not algorithm:
            return jsonify({'valid': False, 'error': 'No algorithm specified'})
        
        if algorithm == 'none':
            return jsonify({'valid': False, 'error': 'Algorithm "none" not allowed'})
        
        # Get verifying key
        verifying_key = get_verifying_key(algorithm)
        
        # Validate
        payload = jwt.decode(token, verifying_key, algorithms=[algorithm])
        
        return jsonify({
            'valid': True,
            'payload': payload,
            'message': 'Signature is valid'
        })
        
    except jwt.ExpiredSignatureError:
        return jsonify({'valid': False, 'error': 'Token has expired'})
    except jwt.InvalidTokenError as e:
        return jsonify({'valid': False, 'error': str(e)})
    except Exception as e:
        return jsonify({'valid': False, 'error': f'Validation error: {str(e)}'})

@app.route('/validate-jwt-claims', methods=['POST'])
def validate_jwt_claims():
    """Validate JWT with claims validation"""
    try:
        data = request.get_json()
        token = data['jwt']
        
        header = jwt.get_unverified_header(token)
        algorithm = header.get('alg')
        verifying_key = get_verifying_key(algorithm)
        
        # Validate with claims
        payload = jwt.decode(
            token, 
            verifying_key, 
            algorithms=[algorithm],
            audience='jwt-playground',
            issuer='jwt-learning-lab',
            options={
                'verify_exp': True,
                'verify_aud': True,
                'verify_iss': True,
                'require': ['exp', 'aud', 'iss']
            }
        )
        
        return jsonify({
            'valid': True,
            'payload': payload,
            'message': 'Token and claims are valid'
        })
        
    except jwt.ExpiredSignatureError:
        return jsonify({'valid': False, 'error': 'Token has expired'})
    except jwt.InvalidAudienceError:
        return jsonify({'valid': False, 'error': 'Invalid audience'})
    except jwt.InvalidIssuerError:
        return jsonify({'valid': False, 'error': 'Invalid issuer'})
    except jwt.MissingRequiredClaimError as e:
        return jsonify({'valid': False, 'error': f'Missing required claim: {str(e)}'})
    except jwt.InvalidTokenError as e:
        return jsonify({'valid': False, 'error': str(e)})

@app.route('/test-alg-none')
def test_alg_none():
    """Demonstrate the 'none' algorithm attack"""
    payload = {
        'sub': 'attacker',
        'name': 'Malicious User',
        'admin': True,
        'exp': int(time.time()) + 3600
    }
    
    # Create unsigned JWT with "none" algorithm
    header = {'alg': 'none', 'typ': 'JWT'}
    header_b64 = jwt.utils.base64url_encode(json.dumps(header).encode())
    payload_b64 = jwt.utils.base64url_encode(json.dumps(payload).encode())
    
    # No signature for "none" algorithm
    unsigned_jwt = f"{header_b64.decode()}.{payload_b64.decode()}."
    
    return jsonify({
        'attack': 'Algorithm None Attack',
        'description': 'JWT with alg: none bypasses signature verification',
        'malicious_jwt': unsigned_jwt,
        'warning': 'Never accept tokens with alg: none in production!',
        'payload': payload
    })

@app.route('/test-key-confusion')
def test_key_confusion():
    """Demonstrate RS256/HS256 key confusion attack"""
    payload = {
        'sub': 'attacker',
        'name': 'Key Confusion Attack',
        'admin': True,
        'exp': int(time.time()) + 3600
    }
    
    # Create token with HS256 using RSA public key as HMAC secret
    # This is a demonstration - in reality, attacker would need the public key
    try:
        malicious_jwt = jwt.encode(payload, rsa_public_pem, algorithm='HS256')
        
        return jsonify({
            'attack': 'RS256/HS256 Key Confusion',
            'description': 'Using RSA public key as HMAC secret',
            'malicious_jwt': malicious_jwt,
            'warning': 'Always verify algorithm matches expected key type!',
            'payload': payload
        })
    except Exception as e:
        return jsonify({
            'attack': 'RS256/HS256 Key Confusion',
            'error': str(e),
            'description': 'Attempt to use RSA public key as HMAC secret failed'
        })

@app.route('/test-expired')
def test_expired():
    """Create an expired token for testing"""
    payload = {
        'sub': 'test-user',
        'name': 'Test User',
        'exp': int(time.time()) - 3600,  # Expired 1 hour ago
        'iat': int(time.time()) - 7200   # Issued 2 hours ago
    }
    
    expired_jwt = jwt.encode(payload, hmac_secret, algorithm='HS256')
    
    return jsonify({
        'test': 'Expired Token',
        'expired_jwt': expired_jwt,
        'payload': payload,
        'description': 'This token expired 1 hour ago'
    })

@app.route('/test-wrong-audience')
def test_wrong_audience():
    """Create token with wrong audience"""
    payload = {
        'sub': 'test-user',
        'name': 'Test User',
        'aud': 'wrong-application',
        'iss': 'jwt-learning-lab',
        'exp': int(time.time()) + 3600,
        'iat': int(time.time())
    }
    
    wrong_aud_jwt = jwt.encode(payload, hmac_secret, algorithm='HS256')
    
    return jsonify({
        'test': 'Wrong Audience',
        'jwt': wrong_aud_jwt,
        'payload': payload,
        'description': 'This token has wrong audience (should be jwt-playground)'
    })

@app.route('/analyze-token', methods=['POST'])
def analyze_token():
    """Analyze a JWT token"""
    try:
        data = request.get_json()
        token = data['jwt']
        
        # Decode without verification
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, options={"verify_signature": False})
        
        # Check expiration
        now = time.time()
        exp = payload.get('exp')
        iat = payload.get('iat')
        
        analysis = {
            'algorithm': header.get('alg'),
            'type': header.get('typ'),
            'key_id': header.get('kid'),
            'subject': payload.get('sub'),
            'issuer': payload.get('iss'),
            'audience': payload.get('aud'),
            'issued_at': iat,
            'expires_at': exp,
            'current_time': now
        }
        
        if exp:
            analysis['is_expired'] = exp < now
            analysis['time_to_expiry'] = exp - now
        
        if iat:
            analysis['age_seconds'] = now - iat
        
        return jsonify(analysis)
        
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/show-keys')
def show_keys():
    """Show the signing keys (for educational purposes)"""
    return jsonify({
        'hmac_secret': hmac_secret[:10] + '...',
        'rsa_public_key': rsa_public_pem.decode()[:200] + '...',
        'ec_public_key': ec_public_pem.decode()[:200] + '...',
        'warning': 'Private keys are not shown for security reasons'
    })

@app.route('/generate-samples')
def generate_samples():
    """Generate sample JWTs with different algorithms"""
    now = int(time.time())
    payload = {
        'sub': 'demo-user',
        'name': 'Demo User',
        'iat': now,
        'exp': now + 3600,
        'aud': 'jwt-playground',
        'iss': 'jwt-learning-lab'
    }
    
    samples = {}
    
    try:
        samples['HS256'] = jwt.encode(payload, hmac_secret, algorithm='HS256')
        samples['RS256'] = jwt.encode(payload, rsa_private_pem, algorithm='RS256')
        samples['ES256'] = jwt.encode(payload, ec_private_pem, algorithm='ES256')
    except Exception as e:
        samples['error'] = str(e)
    
    return jsonify({
        'sample_tokens': samples,
        'payload': payload,
        'description': 'Sample JWTs using different algorithms'
    })

if __name__ == '__main__':
    print("JWT Learning Playground running on http://localhost:3004")
    print("Interactive JWT creation, decoding, and validation")
    app.run(debug=True, port=3004)