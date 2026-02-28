# Exercise 5: PKCE (Proof Key for Code Exchange)

Learn PKCE implementation for securing OAuth 2.0 flows in public clients.

## 📸 Visual Learning
This module includes interactive diagrams in the `../images/pkce/` directory:
- `01-problem.png` - Authorization code interception attack
- `02-pkce-solution.png` - How PKCE prevents attacks
- `03-flow-complete.png` - Complete PKCE authorization flow
- `04-crypto-security.png` - Cryptographic security analysis
- `05-mobile-example.png` - Mobile banking app example
- `06-spa-example.png` - Single page app implementation

View these visual materials alongside the code for enhanced understanding.

## Setup

```bash
# Install dependencies  
pip install -r requirements.txt

# Terminal 1 - Start PKCE Server
python pkce_server.py

# Terminal 2 - Start PKCE Client
python pkce_client.py
```

**PKCE Server:** http://localhost:3000  
**PKCE Client:** http://localhost:3005

## What You'll Learn

### PKCE Overview

**RFC 7636** - Proof Key for Code Exchange

PKCE solves the **authorization code interception attack** for public clients that cannot securely store client secrets.

### The Problem

Traditional OAuth 2.0 authorization code flow:

```
1. App → Auth Server: Get authorization code
2. Auth Server → App: Redirect with code
3. 🚨 ATTACKER can intercept code in redirect
4. Attacker → Token Endpoint: Exchange code for token
```

### PKCE Solution

Dynamic proof key prevents code misuse:

```
1. App generates random code_verifier
2. App creates code_challenge = SHA256(code_verifier)  
3. App → Auth Server: code_challenge
4. Auth Server stores code_challenge
5. 🚨 ATTACKER intercepts code (but no verifier!)
6. App → Token Endpoint: code + code_verifier
7. Server verifies: SHA256(code_verifier) == stored code_challenge
```

## PKCE Parameters

### Code Verifier
- **Length:** 43-128 characters
- **Characters:** A-Z, a-z, 0-9, `-`, `.`, `_`, `~`
- **Generation:** Cryptographically random
- **Example:** `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`

### Code Challenge
- **Method S256:** `base64url(SHA256(code_verifier))`
- **Method plain:** `code_verifier` (not recommended)
- **Example:** `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`

### Code Challenge Method
- **S256:** SHA256 hashing (recommended)
- **plain:** No transformation (fallback)

## PKCE Flow Steps

### 1. Client Generates PKCE Parameters
```python
import secrets, hashlib, base64

# Generate code verifier
code_verifier = base64.urlsafe_b64encode(
    secrets.token_bytes(32)
).decode('utf-8').rstrip('=')

# Create code challenge
digest = hashlib.sha256(code_verifier.encode()).digest()
code_challenge = base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')
```

### 2. Authorization Request
```
GET /authorize?
  response_type=code&
  client_id=spa-client&
  redirect_uri=...&
  scope=read&
  state=xyz&
  code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&
  code_challenge_method=S256
```

### 3. Authorization Response
```
HTTP/1.1 302 Found
Location: https://client.app/callback?code=abc123&state=xyz
```

### 4. Token Request
```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=abc123&
client_id=spa-client&
redirect_uri=...&
code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

### 5. Server Verification
```python
def verify_code_challenge(code_verifier, stored_challenge):
    computed = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).decode('utf-8').rstrip('=')
    return computed == stored_challenge
```

## Security Benefits

### ✅ Protection Against
- **Authorization code interception**
- **Malicious apps on same device**
- **Network eavesdropping**
- **Replay attacks**
- **Man-in-the-middle attacks**

### 🔒 Security Properties
- **Dynamic secrets:** New verifier per flow
- **Cryptographic binding:** SHA256 verification
- **No client secret required**
- **Forward secrecy:** Verifier not reused

## Client Types

### Public Clients (PKCE Required)
- **Single Page Apps (SPAs)**
- **Mobile applications**
- **Desktop applications**
- **CLI tools**

### Confidential Clients (PKCE Optional)
- **Web applications with backend**
- **Server-to-server applications**
- **Can securely store client secret**

## Implementation Notes

### Server Requirements
1. **Support PKCE parameters** in authorization endpoint
2. **Store code_challenge** with authorization code
3. **Verify code_verifier** in token endpoint
4. **Reject plain method** for security (optional)
5. **Require PKCE** for public clients

### Client Requirements  
1. **Generate cryptographically random verifier**
2. **Compute challenge correctly**
3. **Store verifier securely** (memory, not localStorage)
4. **Send verifier** in token request
5. **Handle PKCE errors** gracefully

## Testing & Security

### Test Scenarios
- ✅ Valid PKCE flow (S256 method)
- ✅ Plain method fallback
- ❌ Invalid code verifier
- ❌ Missing PKCE parameters
- ❌ Wrong challenge method
- ❌ Code replay attempts

### Security Testing
```python
# Test invalid verifier
invalid_verifier = "wrong-verifier"
# Should return: {"error": "invalid_grant"}

# Test missing verifier  
# Should return: {"error": "invalid_request"}

# Test plain method (if allowed)
code_challenge = code_verifier  # No hashing
```

## Real-World Usage

### Mobile Apps
- **OAuth 2.0 for native apps** (RFC 8252)
- **System browser** for authorization
- **Custom URL schemes** for redirect
- **PKCE mandatory** for security

### Single Page Apps  
- **Authorization code flow with PKCE**
- **No client secret** in JavaScript
- **Secure token storage** considerations
- **Token refresh** strategies

## Common Pitfalls

### ❌ Implementation Errors
- **Weak random generation**
- **Incorrect base64url encoding**
- **Storing verifier in localStorage**
- **Allowing plain method in production**
- **Not validating challenge method**

### ✅ Best Practices
- **Use S256 method only**
- **Generate 32+ byte random verifiers**
- **Clear verifier after use**
- **Validate all PKCE parameters**
- **Implement proper error handling**

## Test Credentials

- **alice** / **secret**
- **bob** / **test123**

## Next Steps

Move to `06-service-accounts` to learn machine-to-machine authentication using client credentials flow.