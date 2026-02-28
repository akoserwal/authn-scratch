"""
Service Account Client Examples
Demonstrates different service account authentication patterns.
"""

import requests
import time
import jwt
import secrets
from datetime import datetime, timedelta
import json

class ServiceAccountClient:
    """Base service account client"""
    
    def __init__(self, auth_server_url='http://localhost:3006'):
        self.auth_server_url = auth_server_url
        self.token_endpoint = f"{auth_server_url}/token"
        self.introspect_endpoint = f"{auth_server_url}/introspect"
        self.protected_resource = f"{auth_server_url}/api/protected"
        
        self.access_token = None
        self.token_expires_at = None
    
    def is_token_valid(self):
        """Check if current token is still valid"""
        if not self.access_token or not self.token_expires_at:
            return False
        return time.time() < (self.token_expires_at - 60)  # 60 second buffer
    
    def get_access_token(self):
        """Get access token - must be implemented by subclasses"""
        raise NotImplementedError
    
    def call_api(self, url=None, method='GET'):
        """Make authenticated API call"""
        if not self.is_token_valid():
            print("Token invalid or expired, getting new token...")
            self.get_access_token()
        
        if not self.access_token:
            raise Exception("Failed to obtain access token")
        
        headers = {'Authorization': f'Bearer {self.access_token}'}
        url = url or self.protected_resource
        
        response = requests.request(method, url, headers=headers)
        return response


class ClientCredentialsClient(ServiceAccountClient):
    """Client using OAuth 2.0 Client Credentials Grant"""
    
    def __init__(self, client_id, client_secret, scopes=None, **kwargs):
        super().__init__(**kwargs)
        self.client_id = client_id
        self.client_secret = client_secret
        self.scopes = scopes or []
    
    def get_access_token(self):
        """Request access token using client credentials"""
        token_data = {
            'grant_type': 'client_credentials',
            'client_id': self.client_id,
            'client_secret': self.client_secret
        }
        
        if self.scopes:
            token_data['scope'] = ' '.join(self.scopes)
        
        try:
            response = requests.post(self.token_endpoint, data=token_data)
            response.raise_for_status()
            
            token_response = response.json()
            self.access_token = token_response['access_token']
            self.token_expires_at = time.time() + token_response['expires_in']
            
            print(f"✅ Got access token for {self.client_id}")
            return token_response
            
        except requests.RequestException as e:
            print(f"❌ Token request failed: {e}")
            if hasattr(e.response, 'text'):
                print(f"Response: {e.response.text}")
            raise


class JWTBearerClient(ServiceAccountClient):
    """Client using JWT Bearer Assertion Grant"""
    
    def __init__(self, client_id, private_key, audience=None, **kwargs):
        super().__init__(**kwargs)
        self.client_id = client_id
        self.private_key = private_key
        self.audience = audience or f"{self.auth_server_url}/token"
    
    def create_jwt_assertion(self):
        """Create JWT assertion for authentication"""
        now = int(time.time())
        
        claims = {
            'iss': self.client_id,           # Issuer (client ID)
            'sub': self.client_id,           # Subject (client ID)
            'aud': self.audience,            # Audience (token endpoint)
            'exp': now + 300,                # Expires in 5 minutes
            'iat': now,                      # Issued at
            'jti': secrets.token_urlsafe(16) # Unique JWT ID
        }
        
        assertion = jwt.encode(claims, self.private_key, algorithm='RS256')
        return assertion, claims
    
    def get_access_token(self):
        """Request access token using JWT bearer assertion"""
        assertion, claims = self.create_jwt_assertion()
        
        token_data = {
            'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'assertion': assertion
        }
        
        try:
            response = requests.post(self.token_endpoint, data=token_data)
            response.raise_for_status()
            
            token_response = response.json()
            self.access_token = token_response['access_token']
            self.token_expires_at = time.time() + token_response['expires_in']
            
            print(f"✅ Got access token for {self.client_id} using JWT assertion")
            print(f"   JWT claims: {json.dumps(claims, indent=2)}")
            return token_response
            
        except requests.RequestException as e:
            print(f"❌ JWT Bearer token request failed: {e}")
            if hasattr(e.response, 'text'):
                print(f"Response: {e.response.text}")
            raise


def demo_client_credentials():
    """Demo client credentials flow"""
    print("\n" + "="*60)
    print("🔐 CLIENT CREDENTIALS FLOW DEMO")
    print("="*60)
    
    # Different service accounts
    clients = [
        {
            'id': 'api-service',
            'secret': 'api-service-secret-12345',
            'scopes': ['read', 'write'],
            'name': 'API Gateway Service'
        },
        {
            'id': 'data-processor',
            'secret': 'data-processor-secret-67890',
            'scopes': ['read', 'process'],
            'name': 'Data Processing Service'
        },
        {
            'id': 'reporting-service',
            'secret': 'reporting-secret-abcde',
            'scopes': ['read'],
            'name': 'Reporting Service'
        }
    ]
    
    for client_config in clients:
        print(f"\n📋 Testing {client_config['name']}")
        print(f"   Client ID: {client_config['id']}")
        print(f"   Scopes: {', '.join(client_config['scopes'])}")
        
        try:
            client = ClientCredentialsClient(
                client_id=client_config['id'],
                client_secret=client_config['secret'],
                scopes=client_config['scopes']
            )
            
            # Get token
            token_response = client.get_access_token()
            print(f"   Token: {token_response['access_token'][:20]}...")
            print(f"   Expires in: {token_response['expires_in']} seconds")
            
            # Call protected API
            api_response = client.call_api()
            if api_response.status_code == 200:
                data = api_response.json()
                print(f"   ✅ API call successful")
                print(f"   Permissions: {', '.join(data.get('permissions', []))}")
            else:
                print(f"   ❌ API call failed: {api_response.status_code}")
                
        except Exception as e:
            print(f"   ❌ Error: {e}")


def demo_jwt_bearer():
    """Demo JWT bearer assertion flow"""
    print("\n" + "="*60)
    print("🔑 JWT BEARER ASSERTION FLOW DEMO")
    print("="*60)
    
    try:
        # Get server public key for demo (in practice, client has their own key pair)
        server_response = requests.get('http://localhost:3006/debug')
        server_data = server_response.json()
        
        # For demo purposes, we'll generate a JWT assertion using server endpoint
        jwt_response = requests.get('http://localhost:3006/generate-jwt-assertion?client_id=jwt-service')
        jwt_data = jwt_response.json()
        
        if 'assertion' not in jwt_data:
            print(f"❌ Failed to generate JWT assertion: {jwt_data}")
            return
        
        print(f"📜 Generated JWT Assertion:")
        print(f"   Assertion: {jwt_data['assertion'][:50]}...")
        print(f"   Claims: {json.dumps(jwt_data['claims'], indent=6)}")
        
        # Use JWT for token request
        token_data = {
            'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'assertion': jwt_data['assertion']
        }
        
        token_response = requests.post('http://localhost:3006/token', data=token_data)
        
        if token_response.status_code == 200:
            token_data = token_response.json()
            print(f"\n✅ Got access token using JWT assertion")
            print(f"   Token: {token_data['access_token'][:20]}...")
            print(f"   Scope: {token_data['scope']}")
            
            # Test API call
            headers = {'Authorization': f"Bearer {token_data['access_token']}"}
            api_response = requests.get('http://localhost:3006/api/protected', headers=headers)
            
            if api_response.status_code == 200:
                api_data = api_response.json()
                print(f"   ✅ API call successful")
                print(f"   Client: {api_data['client_id']}")
                print(f"   Token type: {api_data['token_type']}")
            else:
                print(f"   ❌ API call failed: {api_response.status_code}")
        else:
            print(f"❌ Token request failed: {token_response.status_code}")
            print(f"   Response: {token_response.text}")
            
    except Exception as e:
        print(f"❌ JWT Bearer demo failed: {e}")


def demo_token_introspection():
    """Demo token introspection"""
    print("\n" + "="*60)
    print("🔍 TOKEN INTROSPECTION DEMO")
    print("="*60)
    
    try:
        # Get a token first
        client = ClientCredentialsClient(
            client_id='api-service',
            client_secret='api-service-secret-12345',
            scopes=['read', 'admin']
        )
        
        token_response = client.get_access_token()
        token = token_response['access_token']
        
        print(f"🎫 Token to introspect: {token[:20]}...")
        
        # Introspect the token
        introspect_data = {'token': token}
        introspect_response = requests.post('http://localhost:3006/introspect', data=introspect_data)
        
        if introspect_response.status_code == 200:
            introspection = introspect_response.json()
            print(f"\n📋 Token Introspection Result:")
            print(json.dumps(introspection, indent=2))
        else:
            print(f"❌ Introspection failed: {introspect_response.status_code}")
            
    except Exception as e:
        print(f"❌ Token introspection demo failed: {e}")


def demo_token_lifecycle():
    """Demo token lifecycle management"""
    print("\n" + "="*60)
    print("♻️ TOKEN LIFECYCLE DEMO")
    print("="*60)
    
    try:
        client = ClientCredentialsClient(
            client_id='data-processor',
            client_secret='data-processor-secret-67890'
        )
        
        print("🔄 Initial token request...")
        client.get_access_token()
        initial_token = client.access_token
        
        print(f"   Token: {initial_token[:20]}...")
        print(f"   Valid until: {datetime.fromtimestamp(client.token_expires_at)}")
        
        # Make API calls
        print("\n📞 Making multiple API calls...")
        for i in range(3):
            response = client.call_api()
            if response.status_code == 200:
                print(f"   Call {i+1}: ✅ Success")
            else:
                print(f"   Call {i+1}: ❌ Failed ({response.status_code})")
        
        print(f"\n⏰ Token reuse - same token: {client.access_token == initial_token}")
        
        # Force token refresh by clearing current token
        print("\n🔄 Forcing token refresh...")
        client.access_token = None
        response = client.call_api()
        
        if response.status_code == 200:
            print(f"   ✅ New token obtained: {client.access_token[:20]}...")
            print(f"   New token: {client.access_token != initial_token}")
        
    except Exception as e:
        print(f"❌ Token lifecycle demo failed: {e}")


def main():
    """Run all service account demos"""
    print("🚀 SERVICE ACCOUNT AUTHENTICATION DEMOS")
    print("Make sure the auth server is running on http://localhost:3006")
    
    try:
        # Check if server is running
        response = requests.get('http://localhost:3006/debug')
        if response.status_code != 200:
            print("❌ Auth server not reachable at http://localhost:3006")
            return
        
        print("✅ Auth server is running")
        
        # Run demos
        demo_client_credentials()
        demo_jwt_bearer()
        demo_token_introspection()
        demo_token_lifecycle()
        
        print("\n" + "="*60)
        print("✅ ALL DEMOS COMPLETED")
        print("="*60)
        
    except requests.ConnectionError:
        print("❌ Cannot connect to auth server. Please start it first:")
        print("   python auth_server.py")
    except Exception as e:
        print(f"❌ Demo failed: {e}")


if __name__ == '__main__':
    main()