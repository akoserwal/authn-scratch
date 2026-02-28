#!/usr/bin/env python3
"""
Quick test to verify the session persistence fix works
"""

import requests
import json

def test_oauth_session_fix():
    """Test the OAuth session persistence fix"""
    print("🧪 Testing OAuth Session Persistence Fix")
    print("=" * 50)
    
    base_url = "http://localhost:3002"
    
    try:
        # Test 1: Check initial session state
        print("\n1. Checking initial session state...")
        resp = requests.get(f"{base_url}/debug-session")
        if resp.status_code == 200:
            data = resp.json()
            print(f"   ✅ Session API working")
            print(f"   📊 Session keys: {data.get('session_keys', [])}")
            print(f"   🌐 Client IP: {data.get('client_ip', 'unknown')}")
        else:
            print(f"   ❌ Session API failed: {resp.status_code}")
            return False
            
        # Test 2: Start login flow (this should populate session)
        print("\n2. Starting OAuth login flow...")
        resp = requests.get(f"{base_url}/login", allow_redirects=False)
        if resp.status_code == 302:
            print(f"   ✅ Login redirect working")
            auth_url = resp.headers.get('Location', '')
            if 'state=' in auth_url:
                print(f"   🔑 State parameter found in redirect URL")
            else:
                print(f"   ⚠️  No state parameter in redirect")
        else:
            print(f"   ❌ Login failed: {resp.status_code}")
            return False
            
        # Test 3: Check session after login attempt
        print("\n3. Checking session after login...")
        resp = requests.get(f"{base_url}/debug-session")
        if resp.status_code == 200:
            data = resp.json()
            has_state = data.get('has_oauth_state', False)
            fallback_keys = data.get('fallback_store_keys', [])
            
            print(f"   📊 Session has state: {has_state}")
            print(f"   💾 Fallback store keys: {fallback_keys}")
            print(f"   🔒 Session permanent: {data.get('session_permanent', False)}")
            
            if has_state or len(fallback_keys) > 0:
                print("   ✅ Session persistence working!")
                return True
            else:
                print("   ❌ Session persistence failed")
                return False
        else:
            print(f"   ❌ Debug API failed: {resp.status_code}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("   ❌ OAuth client not running on port 3002")
        print("   💡 Start with: cd 02-oauth2 && python client.py")
        return False
    except Exception as e:
        print(f"   ❌ Test failed: {e}")
        return False

def test_pkce_session_fix():
    """Test the PKCE session persistence fix"""
    print("\n🧪 Testing PKCE Session Persistence Fix")
    print("=" * 50)
    
    base_url = "http://localhost:3005"
    
    try:
        # Test PKCE session
        print("\n1. Testing PKCE session persistence...")
        resp = requests.get(f"{base_url}/login?method=S256", allow_redirects=False)
        if resp.status_code == 302:
            print("   ✅ PKCE login redirect working")
        else:
            print(f"   ❌ PKCE login failed: {resp.status_code}")
            return False
            
        # Check PKCE session state
        resp = requests.get(f"{base_url}/debug-session")
        if resp.status_code == 200:
            data = resp.json()
            has_verifier = data.get('has_code_verifier', False)
            has_pkce = data.get('has_pkce_params', False)
            fallback_data = data.get('fallback_has_data', False)
            
            print(f"   🔑 Has code verifier: {has_verifier}")
            print(f"   📦 Has PKCE params: {has_pkce}")
            print(f"   💾 Fallback has data: {fallback_data}")
            
            if has_verifier or has_pkce or fallback_data:
                print("   ✅ PKCE session persistence working!")
                return True
            else:
                print("   ❌ PKCE session persistence failed")
                return False
        else:
            print(f"   ❌ PKCE debug API failed: {resp.status_code}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("   ❌ PKCE client not running on port 3005")
        print("   💡 Start with: cd 05-pkce && python pkce_client.py")
        return False
    except Exception as e:
        print(f"   ❌ PKCE test failed: {e}")
        return False

def main():
    """Run all tests"""
    print("🚀 Session Persistence Fix Verification")
    print("=" * 60)
    
    oauth_ok = test_oauth_session_fix()
    pkce_ok = test_pkce_session_fix()
    
    print("\n" + "=" * 60)
    print("📋 TEST RESULTS:")
    print(f"   OAuth Session Fix: {'✅ WORKING' if oauth_ok else '❌ FAILED'}")
    print(f"   PKCE Session Fix:  {'✅ WORKING' if pkce_ok else '❌ FAILED'}")
    
    if oauth_ok and pkce_ok:
        print("\n🎉 ALL TESTS PASSED!")
        print("   The 'state invalid' error should now be fixed.")
        print("   Try the OAuth flow in your browser.")
    else:
        print("\n🔧 TROUBLESHOOTING:")
        if not oauth_ok:
            print("   • Start OAuth client: cd 02-oauth2 && python client.py")
        if not pkce_ok:
            print("   • Start PKCE client: cd 05-pkce && python pkce_client.py")
        print("   • Clear browser data and try again")

if __name__ == '__main__':
    main()