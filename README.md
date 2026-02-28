# Authentication & Authorization Learning Lab

A comprehensive, hands-on tutorial for understanding modern authentication and authorization protocols from the ground up.

## 🎯 Learning Objectives

By completing this lab, you will understand:
- **HTTP authentication fundamentals** (sessions, cookies, Basic Auth)
- **OAuth 2.0 authorization framework** (authorization code flow, scopes, tokens)
- **OpenID Connect identity layer** (ID tokens, UserInfo, discovery)
- **JWT structure and validation** (signatures, claims, security)
- **PKCE security enhancement** (for mobile and SPA applications)
- **Service account patterns** (machine-to-machine authentication)
- **Real-world implementation** (production-ready applications)

## 📚 Course Structure

### Progressive Learning Path

Each module builds upon previous concepts with working code examples and interactive demos.

```
01-basics → 02-oauth2 → 03-oidc → 04-jwt → 05-pkce → 06-service-accounts → 07-real-world
```

## 📂 Module Overview

### [01-basics](01-basics/) - HTTP Authentication Fundamentals
**⏱️ 30 minutes** | **🔧 Technologies:** Flask, bcrypt

Learn the building blocks of web authentication:
- Session-based authentication with server-side storage
- HTTP Basic authentication with Authorization headers  
- Security considerations and best practices

**Key Concepts:**
- Authentication vs authorization
- Session management and cookies
- HTTP headers and security headers
- Password hashing and validation

**Demo:** Interactive web interface for testing different auth methods

---

### [02-oauth2](02-oauth2/) - OAuth 2.0 Authorization Framework  
**⏱️ 45 minutes** | **🔧 Technologies:** Flask, requests

Master the OAuth 2.0 authorization code flow:
- Complete authorization server implementation
- Client application demonstrating full flow
- Token endpoints, introspection, and discovery

**Key Concepts:**
- OAuth 2.0 roles (client, server, resource owner, resource server)
- Authorization code flow step-by-step
- Access tokens and refresh tokens
- Scope-based permissions

**Demo:** Full OAuth flow with authorization server and client app

---

### [03-oidc](03-oidc/) - OpenID Connect Identity Layer
**⏱️ 45 minutes** | **🔧 Technologies:** Flask, PyJWT, jwcrypto

Add identity to OAuth 2.0 with OpenID Connect:
- OIDC Provider with ID token generation
- Multiple authentication flows (code, implicit, hybrid)
- UserInfo endpoint and JWKS key management

**Key Concepts:**
- ID tokens vs access tokens
- Standard identity claims (sub, name, email)
- OIDC discovery and metadata
- JWT signature verification

**Demo:** OIDC flows with ID token validation and user claims

---

### [04-jwt](04-jwt/) - JSON Web Token Deep Dive
**⏱️ 45 minutes** | **🔧 Technologies:** PyJWT, cryptography, jwcrypto

Master JWT structure, validation, and security:
- Interactive JWT playground for creation and decoding
- Multiple signing algorithms (HMAC, RSA, ECDSA)
- Security testing and common vulnerabilities

**Key Concepts:**
- JWT structure (header.payload.signature)
- Symmetric vs asymmetric signing
- Token validation and claims verification
- Common attacks (alg confusion, weak secrets)

**Demo:** JWT playground with security testing scenarios

---

### [05-pkce](05-pkce/) - Proof Key for Code Exchange
**⏱️ 30 minutes** | **🔧 Technologies:** Flask, hashlib, base64

Secure OAuth 2.0 for public clients:
- PKCE-enabled authorization server
- Client demonstrating code challenge/verifier flow
- Security enhancements for mobile and SPA apps

**Key Concepts:**
- Authorization code interception attacks
- Dynamic code verifiers and challenges
- SHA256 challenge methods
- Public vs confidential clients

**Demo:** PKCE flow with code challenge validation

---

### [06-service-accounts](06-service-accounts/) - Machine-to-Machine Auth
**⏱️ 45 minutes** | **🔧 Technologies:** Flask, PyJWT, requests

Authentication for automated systems:
- OAuth 2.0 Client Credentials Grant
- JWT Bearer Assertion authentication
- Service account management and security

**Key Concepts:**
- Service-to-service authentication
- Client credentials vs JWT assertions
- Token caching and renewal strategies
- Security best practices for automation

**Demo:** Multiple service account authentication patterns

---

### [07-real-world](07-real-world/) - Production Applications
**⏱️ 60 minutes** | **🔧 Technologies:** Flask, Flask-CORS, python-dotenv

Complete, production-ready implementations:
- SPA + API backend with OIDC authentication
- Microservices architecture patterns
- Enterprise authentication scenarios

**Key Concepts:**
- CORS configuration and security
- Error handling and resilience patterns
- Role-based and scope-based authorization
- Production deployment considerations

**Demo:** Full-stack application with authentication

## 🚀 Quick Start

### Prerequisites
- **Python 3.8+** with pip
- **Web browser** (Chrome, Firefox, Safari)
- **Terminal/Command line** access
- **Basic understanding** of HTTP and web development

### Installation
```bash
# Clone or download the project
cd authn-scratch

# Each module has its own requirements
cd 01-basics
pip install -r requirements.txt
```

### Running Your First Exercise
```bash
# Start the basic authentication server
cd 01-basics
python server.py

# Open browser to http://localhost:3001
# Try login with: alice / secret
```

## 🎓 Learning Path Recommendations

### For Beginners
**Start here if you're new to authentication:**
1. **01-basics** - Understand HTTP auth fundamentals
2. **04-jwt** - Learn about tokens and signing
3. **02-oauth2** - Grasp OAuth 2.0 concepts
4. **03-oidc** - Add identity layer
5. **07-real-world** - See complete applications

### For OAuth 2.0 Developers  
**Skip to OAuth if you know basic auth:**
1. **02-oauth2** - Master the authorization code flow
2. **05-pkce** - Secure public clients
3. **06-service-accounts** - Machine-to-machine patterns
4. **07-real-world** - Production implementations

### For Security Engineers
**Focus on security aspects:**
1. **04-jwt** - Token security and validation
2. **05-pkce** - Code interception prevention
3. **06-service-accounts** - Service security patterns
4. **07-real-world** - Production security practices

### For Frontend Developers
**SPA and mobile app authentication:**
1. **01-basics** - Session vs token auth
2. **03-oidc** - Identity tokens for users
3. **05-pkce** - Secure flows for SPAs
4. **07-real-world** - Complete SPA implementation

## 🔧 Technology Stack

| Component | Technology | Purpose |
|-----------|------------|---------|
| **Backend** | Python Flask | HTTP servers and APIs |
| **Frontend** | Vanilla HTML/JS | Interactive demos (no frameworks needed) |
| **Cryptography** | PyJWT, jwcrypto | Token signing and validation |
| **HTTP Client** | requests | Service-to-service communication |
| **Security** | bcrypt, hashlib | Password hashing and PKCE |

**Why These Choices:**
- **Python Flask**: Simple, educational, easy to understand
- **No Frontend Frameworks**: Focus on authentication, not React/Vue
- **Standard Libraries**: Real-world applicable knowledge
- **Minimal Dependencies**: Easy setup and deployment

## 🔒 Security Considerations

This lab demonstrates authentication concepts with working examples. **Important security notes:**

### ⚠️ Development vs Production
- **Hardcoded secrets**: Replace with environment variables
- **HTTP vs HTTPS**: Use HTTPS in production
- **Error handling**: Don't expose sensitive information
- **Key management**: Use proper key rotation

### ✅ Security Best Practices Covered
- Token validation and signature verification
- Secure session management
- CSRF protection with state parameters
- Proper error handling without information leakage
- Scope-based authorization
- Token expiration and renewal

### 🚫 What NOT to Do
- Store secrets in source code
- Use weak cryptographic keys
- Accept tokens without validation
- Ignore token expiration
- Skip HTTPS in production

## 🐛 Troubleshooting

### Common Issues

**Port Conflicts**
```bash
# Check if port is in use
lsof -i :3001

# Kill process if needed
kill -9 <PID>
```

**Module Not Found**
```bash
# Install requirements in each module
pip install -r requirements.txt

# Or use virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

**CORS Errors**
- Make sure you're accessing the correct URLs
- Check that servers are running on expected ports
- Frontend and backend must be on different ports for CORS demo

**Token Validation Errors**
- Ensure OIDC provider is running before client
- Check that JWKS endpoint is accessible
- Verify token hasn't expired

### Getting Help

1. **Check the module README** - Each module has specific setup instructions
2. **Examine the logs** - Servers print detailed error messages
3. **Verify prerequisites** - Python version, pip packages installed
4. **Test step by step** - Don't skip prerequisite modules

## 🎯 Learning Outcomes

After completing this lab, you will be able to:

### **Implement Authentication Systems**
- Design secure authentication flows for web applications
- Implement OAuth 2.0 and OpenID Connect from scratch
- Validate and secure JWT tokens properly
- Handle authentication errors gracefully

### **Secure Applications**
- Apply PKCE for mobile and SPA security
- Implement proper CORS configuration
- Use scopes and roles for authorization
- Design service-to-service authentication

### **Make Architectural Decisions**
- Choose appropriate authentication methods for different use cases
- Understand trade-offs between session and token-based auth
- Design scalable authentication for microservices
- Plan for production deployment and operations

### **Debug Authentication Issues**
- Diagnose token validation problems
- Understand OAuth error responses
- Debug CORS and cross-origin issues
- Implement proper logging and monitoring

## 🌟 Advanced Topics (Future Extensions)

This lab covers core authentication concepts. Advanced topics for further learning:

- **SAML 2.0** - Enterprise federation protocol
- **WebAuthn/FIDO2** - Passwordless authentication
- **Dynamic Client Registration** - OAuth client management
- **Token Introspection** - Advanced token validation
- **Device Authorization Grant** - IoT device authentication
- **Mutual TLS** - Certificate-based authentication
- **Zero Trust Architecture** - Continuous verification principles

## 📖 Additional Resources

### **Specifications & Standards**
- [RFC 6749 - OAuth 2.0](https://tools.ietf.org/html/rfc6749)
- [RFC 7636 - PKCE](https://tools.ietf.org/html/rfc7636)  
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [RFC 7519 - JWT](https://tools.ietf.org/html/rfc7519)

### **Security Guides**
- [OAuth 2.0 Security Best Practices](https://tools.ietf.org/html/draft-ietf-oauth-security-topics)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

### **Tools & Libraries**
- [jwt.io](https://jwt.io) - JWT debugger
- [OAuth.tools](https://oauth.tools) - OAuth testing tools
- [Postman](https://www.postman.com) - API testing

## 🤝 Contributing

This is an educational project. Contributions welcome:

- **Bug fixes** - Correct any errors in implementations
- **Improvements** - Better explanations or examples  
- **New modules** - Additional authentication topics
- **Documentation** - Clearer instructions or concepts

## 📄 License

Educational use - see individual module licenses.

---

**Ready to master authentication?** Start with [01-basics](01-basics/) and work through each module at your own pace! 🚀