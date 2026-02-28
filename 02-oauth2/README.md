# Exercise 2: OAuth 2.0 Authorization Code Flow

Learn OAuth 2.0 by implementing both authorization server and client application.

## Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Terminal 1 - Start Authorization Server
python auth_server.py

# Terminal 2 - Start Client Application  
python client.py
```

**Authorization Server:** http://localhost:3000  
**Client Application:** http://localhost:3002

## What You'll Learn

### OAuth 2.0 Core Concepts

1. **Roles**
   - **Resource Owner**: User who owns the data
   - **Client**: Application requesting access
   - **Authorization Server**: Issues access tokens
   - **Resource Server**: Hosts protected resources

2. **Authorization Code Flow**
   - Most secure flow for web applications
   - Involves browser redirects
   - Access token never exposed to browser

### Flow Steps

```
1. Client redirects user to authorization server
   GET /authorize?response_type=code&client_id=...

2. User authenticates and grants permission
   Authorization server shows login/consent

3. Authorization server redirects back with code
   GET /callback?code=AUTH_CODE&state=...

4. Client exchanges code for access token
   POST /token with authorization code

5. Client uses access token to access resources
   GET /userinfo with Bearer token
```

## Test Credentials

- **alice** / **secret**
- **bob** / **test123**

## Key Security Features

### State Parameter
- Prevents CSRF attacks
- Client generates random state
- Must match on return

### Authorization Code
- Short-lived (10 minutes)
- Single use only
- Exchanged server-to-server

### Access Token
- Bearer token format
- 1 hour expiration
- Used to access protected resources

## Endpoints

### Authorization Server (port 3000)
- `GET /authorize` - Authorization endpoint
- `POST /token` - Token endpoint  
- `GET /userinfo` - Protected resource
- `POST /introspect` - Token introspection
- `GET /.well-known/oauth-authorization-server` - Metadata

### Client Application (port 3002)
- `GET /` - Main application
- `GET /login` - Start OAuth flow
- `GET /callback` - OAuth callback

## Security Considerations

1. **HTTPS Only**: Use HTTPS in production
2. **State Parameter**: Always validate state
3. **Redirect URI**: Whitelist exact URIs
4. **Client Authentication**: Protect client secret
5. **Token Storage**: Secure token storage
6. **Token Expiration**: Implement proper expiration

## OAuth 2.0 Grant Types

This exercise implements **Authorization Code** flow. Other grant types:

- **Implicit**: Deprecated, tokens in URL
- **Client Credentials**: Machine-to-machine
- **Resource Owner Password**: Direct credentials
- **Refresh Token**: Token renewal

## Next Steps

Move to `03-oidc` to learn how OpenID Connect adds identity layer to OAuth 2.0.