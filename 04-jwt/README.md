# Exercise 4: JSON Web Tokens (JWT)

Deep dive into JWT structure, creation, validation, and security considerations.

## Setup

```bash
pip install -r requirements.txt
python jwt_playground.py
```

**JWT Playground:** http://localhost:3004

## What You'll Learn

### JWT Structure

**JWT = Header.Payload.Signature** (Base64URL encoded)

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
```

### 1. Header
```json
{
  "alg": "HS256",
  "typ": "JWT"
}
```
- **alg**: Signing algorithm
- **typ**: Token type (always "JWT")
- **kid**: Key ID (optional)

### 2. Payload (Claims)
```json
{
  "sub": "1234567890",
  "name": "John Doe",
  "iat": 1516239022,
  "exp": 1516242622
}
```

**Registered Claims (standardized):**
- **iss**: Issuer
- **sub**: Subject (user ID)
- **aud**: Audience (intended recipient)
- **exp**: Expiration time
- **iat**: Issued at
- **nbf**: Not before
- **jti**: JWT ID (unique identifier)

**Public Claims:** Defined in IANA registry or collision-resistant namespace

**Private Claims:** Custom claims for specific applications

### 3. Signature
Ensures token integrity and authenticity:
```
HMACSHA256(
  base64UrlEncode(header) + "." + base64UrlEncode(payload),
  secret
)
```

## Signing Algorithms

### Symmetric Algorithms (HMAC)
- **HS256**: HMAC with SHA-256
- **HS384**: HMAC with SHA-384  
- **HS512**: HMAC with SHA-512

**Characteristics:**
- Same secret for signing and verification
- Faster than asymmetric
- Both parties must have secret

### Asymmetric Algorithms (RSA/ECDSA)
- **RS256/384/512**: RSA with SHA
- **ES256/384/512**: ECDSA with SHA
- **PS256/384/512**: RSA-PSS with SHA

**Characteristics:**
- Private key for signing, public key for verification
- Suitable for distributed systems
- Slower than symmetric

## Security Considerations

### ⚠️ Common Vulnerabilities

1. **Algorithm None Attack**
   ```json
   {"alg": "none", "typ": "JWT"}
   ```
   - Bypasses signature verification
   - **Mitigation**: Never accept "none" algorithm

2. **Algorithm Confusion (RS256 ↔ HS256)**
   - Attacker uses RSA public key as HMAC secret
   - **Mitigation**: Strictly validate algorithm

3. **Weak Secret Keys**
   - Brute force HMAC keys
   - **Mitigation**: Use strong, random secrets (256+ bits)

4. **Missing Validation**
   - Accept expired tokens
   - Ignore audience/issuer
   - **Mitigation**: Validate all claims

### 🛡️ Security Best Practices

1. **Always validate signature**
2. **Check expiration (exp claim)**
3. **Validate audience (aud claim)**
4. **Verify issuer (iss claim)**
5. **Use appropriate algorithms**
6. **Implement proper key management**
7. **Don't store sensitive data in payload**
8. **Use HTTPS for transmission**
9. **Implement token rotation**
10. **Set reasonable expiration times**

## JWT vs. Session Tokens

| Aspect | JWT | Session Token |
|--------|-----|---------------|
| **Storage** | Self-contained | Server-side session store |
| **Validation** | Cryptographic verification | Database/cache lookup |
| **Scalability** | Stateless, easily scalable | Requires shared session store |
| **Size** | Larger (hundreds of bytes) | Smaller (random string) |
| **Revocation** | Difficult (need blacklist) | Easy (delete from store) |
| **Information** | Contains claims | Opaque reference |

## When to Use JWTs

### ✅ Good Use Cases
- **Stateless APIs**: No server-side storage needed
- **Microservices**: Token contains all needed info
- **Single Sign-On**: Token travels between services
- **Mobile apps**: Offline validation possible
- **Federated identity**: Cross-domain authentication

### ❌ Avoid When
- **Frequent revocation needed**: Sessions better
- **Large payloads**: JWTs get unwieldy
- **High security requirements**: Revocation is critical
- **Simple web apps**: Sessions often simpler

## Testing & Debugging

### Interactive Playground Features
- **Create JWTs**: Different algorithms and claims
- **Decode tokens**: See header/payload without verification
- **Validate signatures**: Test cryptographic verification
- **Security tests**: Common attack vectors
- **Algorithm comparison**: HMAC vs RSA vs ECDSA

### External Tools
- **jwt.io**: Online JWT debugger
- **jwt-cli**: Command-line JWT manipulation
- **Browser devtools**: Inspect tokens in storage

## Real-World Examples

### ID Tokens (OpenID Connect)
```json
{
  "iss": "https://accounts.google.com",
  "sub": "110169484474386276334",
  "aud": "your-app-id",
  "exp": 1516242622,
  "iat": 1516239022,
  "name": "John Doe",
  "email": "john@example.com"
}
```

### Access Tokens (OAuth 2.0)
```json
{
  "iss": "https://api.example.com",
  "sub": "user123",
  "aud": "resource-server",
  "scope": "read write",
  "exp": 1516242622
}
```

## Next Steps

Move to `05-pkce` to learn about Proof Key for Code Exchange, enhancing OAuth 2.0 security for mobile and SPA applications.