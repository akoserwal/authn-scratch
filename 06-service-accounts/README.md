# Exercise 6: Service Accounts & Machine-to-Machine Authentication

Learn service account authentication patterns for automated systems and microservices.

## Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Terminal 1 - Start Service Account Auth Server
python auth_server.py

# Terminal 2 - Run Service Account Client Demos
python service_client.py
```

**Auth Server:** http://localhost:3006  
**Interactive Demo:** http://localhost:3006/

## What You'll Learn

### Service Account Concepts

**Service Accounts** = Non-human identities for automated systems

- **API services** calling other APIs
- **Microservices** authentication
- **Background processes** accessing resources
- **CI/CD pipelines** deploying applications

### Key Characteristics

1. **No User Interaction**: Fully automated authentication
2. **Long-lived**: Services run continuously
3. **Scoped Access**: Limited to specific permissions
4. **High Security**: Strong credentials and rotation

## Authentication Methods

### 1. OAuth 2.0 Client Credentials Grant

**Most common** method for service-to-service authentication.

#### Flow Steps
```
1. Service → Auth Server: client_id + client_secret + scopes
2. Auth Server validates credentials
3. Auth Server → Service: access_token
4. Service → API: Authorization: Bearer {token}
```

#### Example Request
```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_id=api-service&
client_secret=api-service-secret-12345&
scope=read+write
```

#### Example Response
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read write"
}
```

### 2. JWT Bearer Assertion (RFC 7523)

**Advanced** method using signed JWT assertions instead of shared secrets.

#### Benefits
- **No shared secrets** to manage
- **Cryptographic proof** of identity
- **Short-lived assertions** (5 minutes)
- **Auditable** - assertions contain claims

#### JWT Assertion Structure
```json
{
  "iss": "service-client-id",
  "sub": "service-client-id", 
  "aud": "https://auth.example.com/token",
  "exp": 1640995200,
  "iat": 1640994900,
  "jti": "unique-jwt-id"
}
```

#### Example Request
```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&
assertion=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...
```

## Service Account Management

### Registration
```json
{
  "client_id": "payment-service",
  "client_secret": "secure-random-secret",
  "name": "Payment Processing Service",
  "scopes": ["payments:read", "payments:write"],
  "grant_types": ["client_credentials"],
  "client_type": "confidential"
}
```

### Scopes & Permissions
| Scope | Permissions | Use Case |
|-------|-------------|----------|
| `read` | GET /api/users, GET /api/data | Read-only access |
| `write` | POST /api/data, PUT /api/data | Write operations |
| `process` | POST /api/process, GET /api/jobs | Background processing |
| `admin` | DELETE /api/users, POST /api/admin | Administrative tasks |

## Security Best Practices

### 🔐 Credential Management

1. **Strong Secrets**
   - 256+ bit entropy
   - Cryptographically random
   - Unique per service

2. **Secret Rotation**
   - Regular rotation (30-90 days)
   - Zero-downtime rotation
   - Automated process

3. **Secret Storage**
   - Environment variables (not code)
   - Secret management systems (HashiCorp Vault, AWS Secrets Manager)
   - Encrypted at rest

### 🛡️ Access Control

1. **Principle of Least Privilege**
   - Minimum required scopes
   - Resource-specific permissions
   - Regular access reviews

2. **Network Security**
   - TLS for all communication
   - Network segmentation
   - IP whitelisting if possible

3. **Monitoring & Auditing**
   - Log all token requests
   - Monitor unusual patterns
   - Alert on failures

### ⏰ Token Management

1. **Short Token Lifetimes**
   - 1 hour maximum
   - Automatic renewal
   - Grace period for rotation

2. **Token Introspection**
   - Validate active tokens
   - Check expiration
   - Verify permissions

3. **Token Revocation**
   - Immediate revocation capability
   - Blacklist support
   - Emergency procedures

## Implementation Patterns

### Basic Client Credentials
```python
class ServiceClient:
    def __init__(self, client_id, client_secret):
        self.client_id = client_id
        self.client_secret = client_secret
        self.access_token = None
        self.token_expires_at = None
    
    def get_access_token(self):
        if self.is_token_valid():
            return self.access_token
            
        response = requests.post('/token', data={
            'grant_type': 'client_credentials',
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'scope': 'read write'
        })
        
        token_data = response.json()
        self.access_token = token_data['access_token']
        self.token_expires_at = time.time() + token_data['expires_in']
        
        return self.access_token
```

### JWT Bearer Assertion
```python
def create_jwt_assertion(client_id, private_key, audience):
    now = int(time.time())
    claims = {
        'iss': client_id,
        'sub': client_id,
        'aud': audience,
        'exp': now + 300,  # 5 minutes
        'iat': now,
        'jti': secrets.token_urlsafe(16)
    }
    
    return jwt.encode(claims, private_key, algorithm='RS256')
```

### Token Caching & Renewal
```python
class TokenManager:
    def __init__(self):
        self.token_cache = {}
        self.lock = threading.Lock()
    
    def get_token(self, service_id):
        with self.lock:
            cached = self.token_cache.get(service_id)
            if cached and self.is_valid(cached):
                return cached['access_token']
            
            new_token = self.request_new_token(service_id)
            self.token_cache[service_id] = new_token
            return new_token['access_token']
```

## Real-World Scenarios

### 1. Microservices Architecture
```
User Service → Auth Server → Token
User Service → Order Service (with token)
Order Service validates token
Order Service → Payment Service (with token)
```

### 2. API Gateway Pattern
```
API Gateway authenticates as service account
API Gateway → Backend Services (service-to-service)
Backend Services trust API Gateway identity
```

### 3. Background Jobs
```
Scheduler → Auth Server → Token
Scheduler → Worker Queue (with token)
Worker processes jobs with service identity
```

### 4. CI/CD Pipeline
```
CI/CD Agent → Auth Server → Token
CI/CD Agent → Deploy API (with token)
Deploy API provisions resources
```

## Troubleshooting

### Common Issues

1. **Token Expired**
   ```json
   {"error": "token_expired"}
   ```
   - Implement automatic renewal
   - Check system clocks

2. **Invalid Client**
   ```json
   {"error": "invalid_client"}
   ```
   - Verify client_id and client_secret
   - Check client registration

3. **Insufficient Scope**
   ```json
   {"error": "insufficient_scope"}
   ```
   - Request correct scopes
   - Verify service permissions

### Monitoring & Alerting

- **High token failure rates**
- **Unusual access patterns**
- **Token expiration without renewal**
- **Failed API calls**
- **Security events**

## Testing

Run the demos to see:
- ✅ Client credentials flow
- ✅ JWT bearer assertions
- ✅ Token introspection
- ✅ Token lifecycle management
- ✅ Error scenarios

## Next Steps

Move to `07-real-world` to see complete applications demonstrating authentication in realistic scenarios.