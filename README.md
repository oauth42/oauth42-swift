# OAuth42Swift

[![Swift](https://img.shields.io/badge/Swift-5.7+-orange.svg)](https://swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-iOS%20|%20macOS%20|%20tvOS%20|%20watchOS-blue.svg)](https://developer.apple.com)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A comprehensive Swift SDK for integrating OAuth42 authentication into iOS, macOS, tvOS, and watchOS applications.

## Features

- ✅ **OAuth2 Authorization Code Flow** with PKCE (S256)
- ✅ **Hosted Social Login** - Google, GitHub, Apple, and other tenant-enabled providers
- ✅ **Automatic Token Refresh** - transparent and seamless
- ✅ **Secure Keychain Storage** - encrypted token persistence
- ✅ **OpenID Connect Support** - full OIDC discovery and UserInfo
- ✅ **Modern Swift** - async/await, Codable, and type-safe APIs
- ✅ **Cross-Platform** - iOS 15+, macOS 12+, tvOS 15+, watchOS 8+
- ✅ **Zero Dependencies** - pure Swift implementation

## Installation

### Swift Package Manager

Add OAuth42Swift to your project using Xcode:

1. **File → Add Package Dependencies**
2. Enter the repository URL:
   ```
   https://github.com/oauth42/oauth42-swift.git
   ```
3. Select version rule (e.g., "Up to Next Major: 1.1.3")
4. Click **Add Package**

Or add it to your `Package.swift` file:

```swift
dependencies: [
    .package(url: "https://github.com/oauth42/oauth42-swift.git", from: "1.1.3")
]
```

## Quick Start

### 1. Import the SDK

```swift
import OAuth42Swift
```

### 2. Initialize the Client

```swift
let client = OAuth42Client(
    clientId: "your-client-id",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://api.oauth42.com",
    hostedAuthBaseURL: "https://auth.oauth42.com",
    tokenStore: KeychainTokenStore(service: "com.example.myapp")
)
```

### 3. Perform Authentication

```swift
// Build authorization URL
let authURL = try await client.buildAuthorizationURL()

// Open in ASWebAuthenticationSession (iOS/macOS)
// ... handle user authentication in browser ...

// Exchange authorization code for tokens
let tokens = try await client.exchangeCodeForTokens(
    code: authorizationCode,
    state: stateFromRedirect
)

// Fetch user information (automatically refreshes token if needed)
let userInfo = try await client.fetchUserInfo()
print("Logged in as: \(userInfo.email)")
```

## Detailed Usage

### Configuration

#### Basic Configuration

```swift
let client = OAuth42Client(
    clientId: "your-client-id",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://api.oauth42.com",
    hostedAuthBaseURL: "https://auth.oauth42.com"
)
```

#### With Secure Token Storage

```swift
let tokenStore = KeychainTokenStore(
    service: "com.example.myapp",
    accessGroup: nil  // Optional: for sharing between apps
)

let client = OAuth42Client(
    clientId: "your-client-id",
    clientSecret: "your-secret",  // Optional for confidential clients
    redirectURI: "myapp://oauth-callback",
    issuer: "https://api.oauth42.com",
    hostedAuthBaseURL: "https://auth.oauth42.com",
    scopes: ["openid", "profile", "email"],  // Default scopes
    tokenStore: tokenStore
)
```

Use the canonical OAuth42 issuer for OpenID Connect discovery and token
exchange. Tenant vanity hosts such as `https://tahoeaccess.oauth42.com` should
not be used as `issuer` unless that host serves `/.well-known/openid-configuration`.

### Authentication Flow

**Note:** OAuth42Swift supports two authentication flows:
1. **Browser-Based Flow** (recommended for third-party apps)
2. **Password Flow** (for first-party apps like OAuth42 Authenticator)

Choose the flow that matches your use case.

---

#### Browser-Based Flow (Recommended for Customer Apps)

##### Step 1: Build Authorization URL

```swift
do {
    let authURL = try await client.buildAuthorizationURL()
    // Open authURL in browser or ASWebAuthenticationSession
} catch {
    print("Failed to build auth URL: \(error)")
}
```

#### Step 2: Handle Redirect (iOS/macOS)

Use `ASWebAuthenticationSession` for secure browser-based authentication:

```swift
import AuthenticationServices

func authenticate() {
    Task {
        do {
            let authURL = try await client.buildAuthorizationURL()

            let session = ASWebAuthenticationSession(
                url: authURL,
                callbackURLScheme: "myapp"
            ) { callbackURL, error in
                Task {
                    await self.handleCallback(callbackURL: callbackURL, error: error)
                }
            }

            session.presentationContextProvider = self
            session.start()

        } catch {
            print("Authentication error: \(error)")
        }
    }
}

func handleCallback(callbackURL: URL?, error: Error?) async {
    guard let callbackURL = callbackURL else {
        print("Authentication cancelled or failed: \(String(describing: error))")
        return
    }

    // Parse query parameters
    guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false),
          let queryItems = components.queryItems else {
        return
    }

    let code = queryItems.first { $0.name == "code" }?.value
    let state = queryItems.first { $0.name == "state" }?.value

    guard let code = code, let state = state else {
        print("Missing code or state in callback")
        return
    }

    do {
        // Exchange code for tokens
        let tokens = try await client.exchangeCodeForTokens(code: code, state: state)
        print("Authentication successful")

        // Fetch user info
        let userInfo = try await client.fetchUserInfo()
        print("Logged in as: \(userInfo.email)")

    } catch {
        print("Token exchange failed: \(error)")
    }
}
```

---

#### Direct Social Login

OAuth42 can proxy tenant-enabled social providers through the hosted auth
service. The SDK keeps the OIDC issuer (`https://api.oauth42.com`) separate from
the hosted social auth host (`https://auth.oauth42.com`) and preserves the
original OAuth scope, state, PKCE challenge, and nonce through the social
provider redirect.

```swift
let client = OAuth42Client(
    clientId: "your-client-id",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://api.oauth42.com",
    hostedAuthBaseURL: "https://auth.oauth42.com"
)

let providers = try await client.fetchHostedSocialProviders()

if providers.contains("google") {
    let googleURL = try await client.buildSocialAuthorizationURL(
        provider: "google",
        isSignup: true
    )
    // Open googleURL in ASWebAuthenticationSession.
}

if providers.contains("github") {
    let githubURL = try await client.buildSocialAuthorizationURL(provider: "github")
    // Open githubURL in ASWebAuthenticationSession.
}

if providers.contains("apple") {
    let appleURL = try await client.buildSocialAuthorizationURL(provider: "apple")
    // Open appleURL in ASWebAuthenticationSession.
}
```

Handle the OAuth callback the same way as the browser-based flow: parse `code`
and `state` from the app redirect URI, then call `exchangeCodeForTokens(code:state:)`.

---

#### Password Flow (First-Party Apps Only)

**⚠️ WARNING:** This flow should ONLY be used for first-party OAuth42 applications like the authenticator app. Third-party apps should use the browser-based flow above.

##### Direct Login (Without MFA)

```swift
do {
    let loginResponse = try await client.authenticateWithPassword(
        email: "user@example.com",
        password: "user_password"
    )

    print("Logged in as: \(loginResponse.user.email)")
    // Tokens remain in the configured secure TokenStore.

} catch OAuth42Error.mfaRequired(let message) {
    // MFA is enabled, need to prompt for code
    print("MFA required: \(message)")
} catch OAuth42Error.invalidCredentials(let message) {
    // Invalid username/password
    print("Login failed: \(message)")
} catch {
    print("Error: \(error)")
}
```

##### Login With MFA

```swift
// First attempt without MFA code
do {
    let loginResponse = try await client.authenticateWithPassword(
        email: "user@example.com",
        password: "user_password"
    )
    // Success - MFA not enabled
} catch OAuth42Error.mfaEnrollmentRequired {
    // Open the trusted sign-in page for setup, then retry sign-in with the same account.
    showEnrollmentInstructions()
} catch OAuth42Error.mfaRequired {
    // MFA is enabled, prompt user for code and retry
    let mfaCode = promptUserForMFACode() // Your UI code

    do {
        let loginResponse = try await client.authenticateWithPassword(
            email: "user@example.com",
            password: "user_password",
            mfaCode: mfaCode
        )

        print("Logged in with MFA: \(loginResponse.user.email)")
    } catch {
        print("MFA verification failed: \(error)")
    }
}
```

##### Complete Password Flow Example

```swift
func loginWithCredentials(email: String, password: String) async {
    do {
        // Try login without MFA first
        let response = try await client.authenticateWithPassword(
            email: email,
            password: password
        )

        // Success!
        handleSuccessfulLogin(response)

    } catch OAuth42Error.mfaRequired {
        // MFA is enabled - show MFA input UI
        showMFAPrompt { mfaCode in
            Task {
                await loginWithMFA(email: email, password: password, mfaCode: mfaCode)
            }
        }

    } catch OAuth42Error.invalidCredentials(let message) {
        showError("Invalid email or password: \(message)")

    } catch {
        showError("Login failed: \(error.localizedDescription)")
    }
}

func loginWithMFA(email: String, password: String, mfaCode: String) async {
    do {
        let response = try await client.authenticateWithPassword(
            email: email,
            password: password,
            mfaCode: mfaCode
        )

        handleSuccessfulLogin(response)

    } catch OAuth42Error.invalidCredentials {
        showError("Invalid MFA code")
    } catch {
        showError("Login failed: \(error.localizedDescription)")
    }
}

func handleSuccessfulLogin(_ response: LoginResponse) {
    // Tokens are automatically stored in Keychain (if configured)
    // Navigate to authenticated screen
    print("Logged in as: \(response.user.email)")
}
```

##### Check MFA Status

```swift
// After authentication, check if user has MFA enabled
do {
    let mfaStatus = try await client.getMFAStatus()

    if mfaStatus.enabled {
        print("MFA is enabled")
        print("Backup codes remaining: \(mfaStatus.backupCodesRemaining ?? 0)")

        if let lastUsed = mfaStatus.lastUsedAt {
            print("Last used: \(lastUsed)")
        }
    } else {
        print("MFA is not enabled")
    }
} catch {
    print("Failed to get MFA status: \(error)")
}
```

---

### Token Management

#### Automatic Token Refresh

The SDK automatically refreshes tokens when they expire:

```swift
// This automatically refreshes the token if expired
let userInfo = try await client.fetchUserInfo()
```

#### Manual Token Refresh

```swift
// Manually refresh tokens
let newTokens = try await client.refreshTokens()
print("Session refreshed")
```

#### Get Valid Access Token

```swift
// Get a valid token (automatically refreshes if expired)
let accessToken = try await client.getValidAccessToken()
```

#### Check Token Status

```swift
if let tokens = try client.getStoredTokens() {
    if tokens.isExpired() {
        print("Token is expired, will auto-refresh on next API call")
    } else {
        print("Token is valid for \(tokens.expiresAt.timeIntervalSinceNow) seconds")
    }
}
```

#### Clear Tokens (Local Logout)

```swift
do {
    try client.clearTokens()
    print("Local tokens cleared")
} catch {
    print("Failed to clear tokens: \(error)")
}
```

#### Full Provider Logout

Use provider logout when the user explicitly signs out and you need the next
sign-in to show account selection instead of automatically reusing the OAuth42
browser session. On iOS/macOS, the SDK owns the full logout sequence.

```swift
Task {
    do {
        try await client.signOut(presentationContextProvider: self)
        print("Logged out completely")
    } catch {
        print("Failed to log out: \(error)")
    }
}
```

Use `clearTokens()` by itself only for local session cleanup, such as
session-expired handling where presenting a browser would be inappropriate.

### Making API Requests

#### Fetch User Information

```swift
// Using stored tokens (auto-refresh)
let userInfo = try await client.fetchUserInfo()
print("User: \(userInfo.email)")

// Using explicit access token
let userInfo = try await client.fetchUserInfo(accessToken: "explicit-token")
```

#### Custom API Requests

Use `makeAuthenticatedRequest()` for custom API endpoints:

```swift
// GET request
let url = URL(string: "https://api.oauth42.com/v1/profile")!
let (data, response) = try await client.makeAuthenticatedRequest(url: url)

if response.statusCode == 200 {
    let profile = try JSONDecoder().decode(Profile.self, from: data)
    print("Profile loaded: \(profile)")
}
```

```swift
// POST request
let url = URL(string: "https://api.oauth42.com/v1/settings")!
let payload = ["theme": "dark", "notifications": true]
let body = try JSONEncoder().encode(payload)

let (data, response) = try await client.makeAuthenticatedRequest(
    url: url,
    method: "POST",
    body: body
)
```

### SwiftUI Integration

```swift
import SwiftUI
import OAuth42Swift
import AuthenticationServices

@MainActor
class AuthManager: ObservableObject {
    @Published var isAuthenticated = false
    @Published var userInfo: UserInfo?
    @Published var error: Error?

    private let client: OAuth42Client

    init() {
        self.client = OAuth42Client(
            clientId: "your-client-id",
            redirectURI: "myapp://oauth-callback",
            issuer: "https://oauth42.example.com",
            tokenStore: KeychainTokenStore(service: "com.example.myapp")
        )

        // Check for existing session
        checkStoredSession()
    }

    func checkStoredSession() {
        Task {
            do {
                // Try to get stored tokens
                if let tokens = try client.getStoredTokens() {
                    // Fetch user info (will auto-refresh if needed)
                    self.userInfo = try await client.fetchUserInfo()
                    self.isAuthenticated = true
                }
            } catch {
                print("No valid session: \(error)")
            }
        }
    }

    func login() async {
        do {
            let authURL = try await client.buildAuthorizationURL()
            // Open authURL in ASWebAuthenticationSession
            // ... handle callback ...
        } catch {
            self.error = error
        }
    }

    func logout(presentationContextProvider: ASWebAuthenticationPresentationContextProviding) {
        Task {
            do {
                try await client.signOut(presentationContextProvider: presentationContextProvider)
                self.isAuthenticated = false
                self.userInfo = nil
            } catch {
                self.error = error
            }
        }
    }
}

// Usage in SwiftUI
struct ContentView: View {
    @StateObject private var auth = AuthManager()

    var body: some View {
        Group {
            if auth.isAuthenticated {
                ProfileView(userInfo: auth.userInfo)
            } else {
                LoginView(auth: auth)
            }
        }
    }
}
```

### Error Handling

The SDK provides comprehensive error types:

```swift
do {
    let userInfo = try await client.fetchUserInfo()
} catch OAuth42Error.authorizationFailed(let message) {
    print("Authorization failed: \(message)")
} catch OAuth42Error.networkError(let error) {
    print("Network error: \(error)")
} catch OAuth42Error.invalidState {
    print("Possible CSRF attack detected")
} catch OAuth42Error.missingRefreshToken {
    print("No refresh token available, re-authentication required")
} catch {
    print("Unknown error: \(error)")
}
```

Available error types:
- `invalidConfiguration(_:)` - Invalid SDK configuration
- `invalidURL(_:)` - Malformed URL
- `networkError(_:)` - Network/HTTP error
- `invalidResponse(_:)` - Invalid server response
- `authorizationFailed(_:)` - Authorization error
- `tokenExchangeFailed(_:)` - Token exchange error
- `refreshFailed(_:)` - Token refresh error
- `refreshTokenRejected` - The server rejected this session's refresh token. Ask the user to sign in again. Temporary failures leave the stored session available for retry.
- `missingRefreshToken` - No refresh token available
- `keychainError(_:)` - Keychain storage error
- `pkceGenerationFailed` - PKCE generation error
- `invalidState` - State mismatch (CSRF protection)
- `userCancelled` - User cancelled authentication
- `mfaRequired(_:)` - MFA code is required (password flow)
- `mfaEnrollmentRequired` - The user must enroll a verification method before retrying password sign-in. The SDK does not forward the enrollment token to the app.
- `invalidCredentials(_:)` - Invalid username/password or MFA code
- `loginFailed(_:)` - Password authentication failed

## Advanced Usage

### Custom URLSession

For custom networking configuration (proxies, SSL pinning, etc.):

```swift
let configuration = URLSessionConfiguration.default
configuration.timeoutIntervalForRequest = 30

let customSession = URLSession(configuration: configuration)

let client = OAuth42Client(
    clientId: "your-client-id",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://oauth42.example.com",
    urlSession: customSession
)
```

### App Groups (for Sharing Tokens)

Share tokens between your app and extensions:

```swift
let tokenStore = KeychainTokenStore(
    service: "com.example.myapp",
    accessGroup: "group.com.example.myapp"  // App Group ID
)
```

### Custom Scopes

```swift
let client = OAuth42Client(
    clientId: "your-client-id",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://oauth42.example.com",
    scopes: ["openid", "profile", "email", "custom:read", "custom:write"]
)
```

### OIDC Discovery

The SDK automatically fetches and caches OIDC configuration:

```swift
let config = try await client.fetchConfiguration()
print("Authorization endpoint: \(config.authorizationEndpoint)")
print("Token endpoint: \(config.tokenEndpoint)")
print("Supported scopes: \(config.scopesSupported ?? [])")
```

## Platform-Specific Notes

### iOS

- Use `ASWebAuthenticationSession` for authentication
- Configure URL scheme in Info.plist:
  ```xml
  <key>CFBundleURLTypes</key>
  <array>
      <dict>
          <key>CFBundleURLSchemes</key>
          <array>
              <string>myapp</string>
          </array>
      </dict>
  </array>
  ```

### macOS

- Use `ASWebAuthenticationSession` for authentication
- May require entitlements for Keychain access

### tvOS

- Limited authentication options (device code flow recommended)
- Consider companion device authentication

### watchOS

- Token storage via Keychain
- Authentication typically handled on paired iPhone

## Requirements

- **iOS**: 15.0+
- **macOS**: 12.0+
- **tvOS**: 15.0+
- **watchOS**: 8.0+
- **Swift**: 5.7+
- **Xcode**: 14.0+

## Security Best Practices

1. **Always use PKCE** - The SDK enforces PKCE (S256) for all authorization flows
2. **Secure storage** - Use `KeychainTokenStore` for production apps
3. **State validation** - The SDK automatically generates and validates state parameters
4. **HTTPS only** - Never use OAuth42 over unencrypted HTTP in production
5. **Redirect URI validation** - Ensure your redirect URI is registered with OAuth42
6. **Token expiration** - The SDK handles token refresh with a 60-second safety buffer

## Testing

The SDK includes unit, adversarial, Keychain, and real HTTPS transport tests:

```bash
# Run macOS and iOS simulator tests
make test

# Run macOS tests only
swift test

# Run specific test
swift test --filter OAuth42ClientTests
```

Test categories:
- Unit tests for all core functionality
- PKCE generation and validation
- Keychain storage operations
- Token expiration logic
- Real HTTPS integration tests with isolated local fixtures (macOS; Python 3 and OpenSSL required)
- Adversarial OIDC, redirect, callback replay, logout race, and Keychain regression tests

## Examples

See the [Examples](Examples/) directory for complete sample applications:
- **iOS-Example**: SwiftUI app with full authentication flow
- **macOS-Example**: AppKit-based macOS application

## Troubleshooting

### Security and test configuration

See [the security audit](docs/SECURITY_AUDIT.md) for findings, regression coverage, platform boundaries, and compatibility changes. `swift test` starts its own HTTPS fixtures on macOS; it does not require a running OAuth42 backend.

The SDK requires HTTPS and issuer-origin OIDC endpoints. ID-token validation requires RS256 and a matching nonce for OpenID login. Pending authorization is single-use and expires after ten minutes. Overlapping token operations fail explicitly; await the current operation before retrying.

Custom bearer requests default to the issuer origin. Authorize another API explicitly:

```swift
let client = OAuth42Client(
    clientId: "YOUR_CLIENT_ID",
    redirectURI: "myapp://oauth-callback",
    issuer: "https://api.oauth42.com",
    tokenStore: KeychainTokenStore(service: "com.example.myapp"),
    allowedResourceOrigins: [URL(string: "https://api.example.com")!]
)
```

Do not embed confidential-client secrets in distributed apps. Do not log tokens or install a TLS delegate that accepts untrusted certificates. Mobile Keychain tokens use `WhenUnlockedThisDeviceOnly`; the macOS login Keychain uses its platform ACL and unlock policy.

### Keychain access errors

Ensure your app has proper Keychain entitlements and signing configuration.

### SSL certificate errors (local development)

For self-signed certificates in development, implement a custom `URLSessionDelegate`:

```swift
class InsecureDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.host == "localhost" {
            if let serverTrust = challenge.protectionSpace.serverTrust {
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
                return
            }
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

let session = URLSession(configuration: .default, delegate: InsecureDelegate(), delegateQueue: nil)
let client = OAuth42Client(..., urlSession: session)
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This SDK is available under the MIT license. See the LICENSE file for more info.

## Support

- **Documentation**: https://docs.oauth42.com
- **Issues**: https://github.com/oauth42/oauth42-swift/issues
- **Main Project**: https://github.com/oauth42/oauth42

## Related Projects

- **OAuth42** - Main OAuth42 authentication server
- **OAuth42 Rust SDK** - Rust client library
- **OAuth42 Python SDK** - Python client library
- **OAuth42 TypeScript SDK** - TypeScript/JavaScript client library

---

### DPoP (optional)

For standard authorization-code and refresh flows, pass a retained installation key:

```swift
let keys = DPoPKeyStore(service: "your.app.installation.\(installationID)")
// Resume: load only. If this returns nil while tokens exist, clear them and sign in again.
let key = try keys.load()
let client = OAuth42Client(
    clientId: clientID, redirectURI: redirectURI, issuer: issuer,
    tokenStore: tokenStore, dpopKey: key)
```

For a **fresh** sign-in, call `keys.create()` first if no key exists. Creation prefers
Secure Enclave and fails when it is unavailable unless
`allowSoftwareFallback: true` is explicitly chosen. Keep the random installation
identifier outside Keychain so reinstall does not reuse an old installation's key.
Do not create a new key to recover an existing refresh grant. Device migration or
key loss requires reauthentication. `clearTokens()` retains the installation key;
when deleting the key, also discard client instances holding it.

Proofs, nonce retries, and the `DPoP` authorization scheme are handled automatically.
A bearer response while DPoP is configured is rejected. Password login and refresh preserve the proof binding and local grant routing. DPoP proves key possession; it does not by
itself attest the device or protect against a compromised process able to sign.

### Pushed authorization and password-session refresh

Call `buildAuthorizationURL(pushedAuthorization: true)` before opening the system
browser when the client requires PAR. Discovery requiring PAR also enables it.
The SDK retains state, nonce and S256 PKCE locally, pushes the request with its
retained DPoP key, and returns an opaque request reference. Errors never fall back
to an ordinary authorization redirect. Complete the existing callback with the
returned code/state; ID-token signature, issuer, audience and nonce checks remain
required. PAR references expire after the server's short transaction window.

DPoP now supports password login and `/auth/refresh` as well as the standard OAuth
flow. The token store persists the local grant type and proof-key thumbprint so
refresh uses the correct endpoint after a restart. Missing/replaced keys and
Bearer response downgrades fail closed; successful refresh never creates a new
proof key. Public native clients still are not confidential clients.

Run `swift test` and `scripts/test-ios.sh` on the local Mac. To verify the actual
O42 backend, run `scripts/test-swift-backend.py` from the companion OAuth42 checkout
with `O42_RUST_CI_CACHE_DIR` set outside that checkout. Its AL2023 fixture and local
Swift test cover trusted TLS, PAR/code/PKCE/nonce, userinfo, refresh, password grant
routing and wrong-key refresh denial. Apple jobs must not run in GitHub Actions.

Apple verification runs on the owner's Mac only. The GitHub macOS workflow has
been removed per the October 14 testing policy; pushing a branch or opening a PR
must not start hosted Apple jobs. Before merging SDK security changes, run the
local macOS/simulator checks and the real-backend bridge documented above, and
record their results in the PR.
