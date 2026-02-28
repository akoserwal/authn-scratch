# Exercise 3: OpenID Connect (OIDC)

Learn how OpenID Connect adds identity layer to OAuth 2.0 with ID tokens.

## Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Terminal 1 - Start OIDC Provider
python oidc_provider.py

# Terminal 2 - Start OIDC Client
python oidc_client.py
```

**OIDC Provider:** http://localhost:3000  
**OIDC Client:** http://localhost:3003

## What You'll Learn

### OpenID Connect Concepts

**OpenID Connect = OAuth 2.0 + Identity Layer**

1. **ID Token**: JWT containing user identity claims
2. **UserInfo Endpoint**: Additional user profile data
3. **Discovery**: Automatic configuration via `/.well-known/openid_configuration`
4. **Scopes**: `openid` (required), `profile`, `email`

### Key Differences from OAuth 2.0

| OAuth 2.0 | OpenID Connect |
|-----------|----------------|
| Authorization only | Authentication + Authorization |
| Access tokens | Access tokens + ID tokens |
| No user identity | Standard identity claims |
| Custom discovery | Standardized discovery |

## OIDC Flows

### 1. Authorization Code Flow
- Most secure for web apps
- ID token returned via token endpoint
- Requires client secret

### 2. Implicit Flow  
- ID token returned directly
- No token endpoint call
- Less secure, being deprecated

### 3. Hybrid Flow
- Combines code and implicit
- Immediate ID token + code for access token

## ID Token Structure

```json
{
  "header": {
    "alg": "RS256",
    "typ": "JWT",
    "kid": "key-id"
  },
  "payload": {
    "iss": "http://localhost:3000",
    "sub": "alice_123",
    "aud": "oidc-demo",
    "exp": 1234567890,
    "iat": 1234567890,
    "auth_time": 1234567890,
    "nonce": "random-nonce",
    "name": "Alice Smith",
    "email": "alice@example.com",
    "email_verified": true
  }
}
```

## Standard Claims

### Required Claims
- `iss`: Issuer identifier
- `sub`: Subject identifier (user ID)
- `aud`: Audience (client ID)
- `exp`: Expiration time
- `iat`: Issued at time

### Profile Claims (scope: profile)
- `name`: Full name
- `given_name`: First name
- `family_name`: Last name
- `picture`: Profile picture URL
- `locale`: Locale/language

### Email Claims (scope: email)
- `email`: Email address
- `email_verified`: Email verification status

## Security Features

### 1. Nonce Parameter
- Prevents replay attacks
- Random value in auth request
- Must match in ID token

### 2. State Parameter
- CSRF protection
- Links request/response

### 3. Token Validation
- Signature verification using JWKS
- Audience validation
- Expiration checks
- Issuer validation

## Discovery Document

OIDC providers expose configuration at:
`/.well-known/openid_configuration`

Contains:
- Authorization/token endpoints
- JWKS URI for public keys
- Supported scopes/claims
- Supported flows

## Test Credentials

- **alice** / **secret**
- **bob** / **test123**

## Common Use Cases

1. **Single Sign-On (SSO)**: Login once, access multiple apps
2. **Social Login**: "Login with Google/Facebook"
3. **Identity Federation**: Connect different identity systems
4. **User Profile**: Access basic user information

## Security Best Practices

1. **Always validate ID tokens** - signature, audience, expiration
2. **Use nonce parameter** - prevents token replay
3. **Validate state parameter** - CSRF protection
4. **Store tokens securely** - server-side sessions
5. **Use HTTPS only** - protect token transmission
6. **Implement proper logout** - clear all session data

## Next Steps

Move to `04-jwt` to learn about JSON Web Token structure and validation in detail.