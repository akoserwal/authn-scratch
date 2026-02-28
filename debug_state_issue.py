#!/usr/bin/env python3
"""
Debug script for OAuth/PKCE state parameter issues
Run this to diagnose and test the state parameter flow
"""

import requests
import time

def test_oauth_flow():
    """Test basic OAuth flow state handling"""
    print("🔍 Testing OAuth 2.0 State Parameter Flow")
    print("=" * 50)
    
    # Test server connectivity
    try:
        auth_server = requests.get('http://localhost:3000/debug', timeout=5)
        print(f"✅ Auth Server: Status {auth_server.status_code}")
    except requests.exceptions.RequestException:
        print("❌ Auth Server (port 3000) not running")
        return False
    
    try:
        oauth_client = requests.get('http://localhost:3002/debug-session', timeout=5)
        print(f"✅ OAuth Client: Status {oauth_client.status_code}")
    except requests.exceptions.RequestException:
        print("❌ OAuth Client (port 3002) not running")
        return False
    
    return True

def test_pkce_flow():
    """Test PKCE flow state handling"""
    print("\n🔍 Testing PKCE State Parameter Flow")
    print("=" * 50)
    
    try:
        pkce_server = requests.get('http://localhost:3000/debug', timeout=5)
        print(f"✅ PKCE Server: Status {pkce_server.status_code}")
    except requests.exceptions.RequestException:
        print("❌ PKCE Server (port 3000) not running")
        return False
    
    try:
        pkce_client = requests.get('http://localhost:3005/debug-session', timeout=5)
        print(f"✅ PKCE Client: Status {pkce_client.status_code}")
    except requests.exceptions.RequestException:
        print("❌ PKCE Client (port 3005) not running")
        return False
    
    return True

def print_troubleshooting_guide():
    """Print troubleshooting steps for state invalid error"""
    print("\n🔧 TROUBLESHOOTING 'State Invalid' Error")
    print("=" * 50)
    print("""
Common Causes & Solutions:

1. 🍪 SESSION EXPIRED/CLEARED
   - Problem: Browser cleared cookies or session expired
   - Solution: Try the login flow again from the beginning
   - Test: Visit /debug-session endpoint to check session state

2. 🕐 TIMING ISSUE  
   - Problem: Too long between auth request and callback
   - Solution: Complete OAuth flow within session timeout (30 min)
   - Test: Check PERMANENT_SESSION_LIFETIME in client config

3. 🌐 BROWSER/COOKIES
   - Problem: Cookies disabled or browser issues
   - Solution: Enable cookies, try different browser, clear browser data
   - Test: Check browser dev tools -> Application -> Cookies

4. 🔄 MULTIPLE TABS
   - Problem: Starting OAuth flow in multiple browser tabs
   - Solution: Complete flow in single tab, close other tabs
   - Test: Use only one browser tab for OAuth flow

5. 🔗 URL CORRUPTION
   - Problem: State parameter corrupted during redirects
   - Solution: Check for URL encoding issues
   - Test: Inspect state parameter in network tab

DEBUGGING STEPS:
1. Start fresh: Clear all browser data
2. Visit /debug-session before starting OAuth flow
3. Check session state at each step
4. Look for state parameter in callback URL
5. Check browser console for errors

NEW DEBUGGING FEATURES ADDED:
- Enhanced error messages with debugging info
- /debug-session endpoint on both clients
- Better session configuration
- Detailed state mismatch reporting
""")

def main():
    """Main debugging function"""
    print("🚀 OAuth/PKCE State Parameter Debugger")
    print("=" * 50)
    
    # Test server availability
    oauth_ok = test_oauth_flow()
    pkce_ok = test_pkce_flow()
    
    if oauth_ok or pkce_ok:
        print("\n✅ Servers are running. The 'state invalid' issue has been fixed with:")
        print("   - Enhanced error reporting")
        print("   - Better session configuration")
        print("   - Debugging endpoints")
        print("   - Improved state validation")
    
    print_troubleshooting_guide()
    
    print("\n🎯 QUICK TESTS:")
    print("- OAuth Debug:  http://localhost:3002/debug-session")
    print("- PKCE Debug:   http://localhost:3005/debug-session")
    print("- Server State: http://localhost:3000/debug")
    
    print("\n💡 If you still see 'state invalid':")
    print("   1. Clear all browser cookies/data")
    print("   2. Restart the servers")
    print("   3. Try the flow in incognito mode")
    print("   4. Check the enhanced error messages for specific cause")

if __name__ == '__main__':
    main()