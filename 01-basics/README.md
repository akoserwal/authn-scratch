# Exercise 1: HTTP Authentication Basics

Learn the fundamentals of web authentication with session-based and HTTP Basic authentication.

## Setup

```bash
pip install -r requirements.txt
python server.py
```

Open http://localhost:3001 in your browser.

## What You'll Learn

### 1. Session-Based Authentication
- Server maintains session state
- Session ID stored in cookie
- Stateful authentication
- Good for traditional web applications

### 2. HTTP Basic Authentication
- Credentials sent in Authorization header
- Base64 encoded (not encrypted!)
- Stateless authentication
- Should only be used over HTTPS

## Test Credentials

- **alice** / **secret**
- **bob** / **test123**

## Key Concepts

1. **Authentication vs Authorization**
   - Authentication: "Who are you?" (login)
   - Authorization: "What can you do?" (permissions)

2. **Session Management**
   - Server stores session data
   - Client receives session cookie
   - Cookie sent with subsequent requests

3. **HTTP Headers**
   - `Authorization: Basic <base64-credentials>`
   - `Set-Cookie: session=<session-id>`

## Security Considerations

- Basic Auth transmits credentials with every request
- Sessions require server-side storage
- Always use HTTPS in production
- Implement proper session timeout
- Consider CSRF protection for session-based auth

## Next Steps

Move to `02-oauth2` to learn about delegated authorization with OAuth 2.0.