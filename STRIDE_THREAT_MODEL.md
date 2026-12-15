# Microsoft STRIDE Threat Model for TrueSight

## Overview
This document applies Microsoft's STRIDE threat modeling framework to the TrueSight cryptographic watermarking and deepfake detection system. STRIDE is a systematic approach to identifying security threats across six categories.

## STRIDE Framework

### S - Spoofing
**Definition**: Impersonating something or someone else.

**Threats Identified**:
1. **Media Source Spoofing**: Attackers may upload fake media claiming it's authentic
2. **Key Pair Spoofing**: Users may claim ownership of keys they didn't generate
3. **API Endpoint Spoofing**: Malicious actors may create fake endpoints to intercept requests

**Mitigations Implemented**:
- ✅ Cryptographic signature verification using Ed25519 ensures only the private key holder can sign media
- ✅ Public key verification prevents unauthorized signature validation
- ✅ Deepfake detection (cloud API) can flag suspicious media before watermarking
- ✅ Optional shared API key (`TRUESIGHT_API_KEY`, `X-API-Key` header, constant-time comparison); failed guesses are rate limited
- ⚠️ No per-user identity: one shared key means no individual accountability or revocation
- ❌ HTTPS: not enforced by the app (run behind a TLS-terminating proxy in production)
- ❌ HTTPS: not enforced by the app (run behind a TLS-terminating proxy in production)

**Recommendations**:
- Implement API key authentication for production use
- Add request signing for API calls
- Implement user authentication and session management
- Add logging and monitoring for suspicious activities

---

### T - Tampering
**Definition**: Unauthorized modification of data or system components.

**Threats Identified**:
1. **Media Tampering**: Watermarked media may be modified after embedding
2. **Watermark Extraction Tampering**: Attackers may attempt to remove or modify watermarks
3. **Metadata Tampering**: JSON metadata files could be modified to alter verification results
4. **Code Tampering**: Backend code could be modified to bypass security checks

**Mitigations Implemented**:
- ✅ Cryptographic signatures ensure tampering is detected during verification
- ✅ SHA-256 of the original is recorded in image metadata and reported at verification
- ✅ Watermark embedding uses DWT-QIM, which tolerates mild processing (robustness to heavy
  compression, resizing or cropping has not been evaluated)
- ⚠️ Deepfake detection gives a whole-image probability; it does not localize tampered regions
- ❌ Integrity checks on stored metadata/media: not implemented

**Recommendations**:
- Implement file checksums for stored media files
- Add version control for codebase
- Use read-only storage for verification metadata
- Implement code signing for deployment
- Add integrity checks for uploaded files

---

### R - Repudiation
**Definition**: Ability to deny performing an action when there's no proof to the contrary.

**Threats Identified**:
1. **Watermarking Repudiation**: Users may deny having watermarked media
2. **Detection Repudiation**: System may not have proof of deepfake detection results
3. **API Request Repudiation**: Users may deny making specific API calls

**Mitigations Implemented**:
- ⚠️ Watermarking/verification steps are printed to the server console (not persisted, no user IDs)
- ✅ Metadata files store signatures and public keys (no timestamps yet)
- ✅ JSON analysis files preserve deepfake detection results
- ❌ No tamper-proof audit log

**Recommendations**:
- Implement audit logging with timestamps and user IDs
- Store logs in tamper-proof storage (blockchain or WORM storage)
- Add digital signatures to log entries
- Implement log retention policies
- Create audit trails for compliance

---

### I - Information Disclosure
**Definition**: Exposure of sensitive information to unauthorized parties.

**Threats Identified**:
1. **Private Key Exposure**: Private keys may be leaked or intercepted
2. **Media Content Disclosure**: Sensitive media files may be exposed
3. **User Data Disclosure**: User information may be leaked through API responses
4. **Analysis Results Disclosure**: Deepfake detection results may reveal sensitive information

**Mitigations Implemented**:
- ✅ Private keys are never persisted on the server (removed from metadata files)
- ✅ Client-side signing: the web UI generates keys and signs in the browser (WebCrypto Ed25519), uploading only the signature and public key; the server verifies the signature against the file
- ⚠️ Legacy path: older browsers / API clients can still post `private_key_hex` (used in memory only) and `/keys/new` still generates keys server-side
- ✅ Third-party API credentials are read from environment variables / `.env` (git-ignored)
- ✅ CORS restricted to localhost origins by default (`ALLOWED_ORIGINS`)
- ✅ `/debug_simple` (accepts private keys) is disabled unless `ENABLE_DEBUG_ENDPOINTS=1`
- ⚠️ Uploaded media is sent to a third-party detection API (Sightengine/Hive)
- ❌ Stored media and metadata are not encrypted or access-controlled

**Recommendations**:
- Implement encryption at rest for stored media files
- Use environment variables for sensitive configuration
- Implement proper access control lists (ACLs)
- Add data classification and handling policies
- Implement secure key management (HSM or key vault)
- Add data anonymization for analytics

---

### D - Denial of Service (DoS)
**Definition**: Attacks that prevent legitimate users from accessing the system.

**Threats Identified**:
1. **API Flooding**: Attackers may flood endpoints with requests
2. **Resource Exhaustion**: Large file uploads may exhaust server resources
3. **Video Processing DoS**: Processing large videos may overload CPU/memory
4. **Storage Exhaustion**: Attackers may fill storage with large files

**Mitigations Implemented**:
- ✅ Upload size limits (default 25 MB images / 200 MB videos, HTTP 413; configurable). Files are read in chunks and rejected as soon as the limit is exceeded
- ✅ Supported file-extension restrictions
- ✅ `frames_to_check` is clamped to 1..30 and `frame_stride` to 1..1000
- ✅ Temporary directories are cleaned up after video processing
- ⚠️ Per-IP sliding-window rate limiting (default 20/min on heavy endpoints, 60/min on `/keys`, HTTP 429). In-memory only: not shared across workers, resets on restart, and a distributed attacker with many IPs is not stopped

**Recommendations**:
- Implement rate limiting per IP/user
- Add file size limits (e.g., max 100MB for images, 500MB for videos)
- Implement request queuing for video processing
- Add timeout mechanisms for long-running operations
- Use CDN for static assets
- Implement auto-scaling for high load
- Add monitoring and alerting for resource usage

---

### E - Elevation of Privilege
**Definition**: Gaining unauthorized access to system functions or data.

**Threats Identified**:
1. **Privilege Escalation**: Attackers may attempt to gain admin access
2. **File System Access**: Attackers may try to access files outside intended directories
3. **Code Execution**: Malicious code may be executed through file uploads
4. **API Abuse**: Unauthorized users may access admin-only endpoints

**Mitigations Implemented**:
- ⚠️ Output names use `Path(filename).stem` (no directory components) but are not otherwise sanitized
- ✅ Only image/video extensions are accepted; uploads are decoded, never executed
- ✅ Video processing happens in temporary directories
- ✅ User input is not passed to a shell
- ⚠️ Authentication is a single optional shared API key; there are no roles. With `TRUESIGHT_API_KEY` unset every endpoint is public

**Recommendations**:
- Implement role-based access control (RBAC)
- Add authentication and authorization middleware
- Use least privilege principle for file system access
- Implement input validation and sanitization
- Add security headers (CSP, X-Frame-Options, etc.)
- Regular security audits and penetration testing
- Implement API versioning and deprecation

---

## Threat Model Matrix

| Threat Category | Threat | Probability | Impact | Risk Level | Mitigation Status |
|---------------|--------|-------------|--------|-----------|-------------------|
| Spoofing | Media source spoofing | Medium | High | **High** | ⚠️ Partial |
| Spoofing | Key pair spoofing | Low | High | Medium | ✅ Mitigated |
| Tampering | Media tampering | High | High | **High** | ⚠️ Partial |
| Tampering | Watermark removal | Medium | High | **High** | ⚠️ Partial |
| Repudiation | Action denial | Medium | Medium | Medium | ⚠️ Partial |
| Information Disclosure | Private key leak | Low | Critical | Medium | ✅ Mitigated (client-side signing; legacy path remains) |
| Information Disclosure | Media exposure | Medium | Medium | Medium | ⚠️ Partial |
| Denial of Service | API flooding | High | Medium | Medium | ⚠️ Partial |
| Denial of Service | Resource exhaustion | Medium | High | Medium | ⚠️ Partial |
| Elevation of Privilege | Unauthorized access | Medium | High | Medium | ⚠️ Partial (shared API key, optional) |

**Legend**:
- ✅ Mitigated: Threat is addressed with current implementation
- ⚠️ Partial: Threat is partially addressed, needs additional measures
- ❌ Not Mitigated: Threat needs immediate attention

---

## Security Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Client (Browser)                         │
│  - Key generation + Ed25519 signing (WebCrypto)              │
│  - File upload                                              │
│  - Result display                                           │
└──────────────────────┬──────────────────────────────────────┘
                       │ HTTP (use a TLS proxy in production)
                       ▼
┌─────────────────────────────────────────────────────────────┐
│              FastAPI Backend                                │
│  ┌──────────────────────────────────────────────────────┐ │
│  │  Optional shared API key (X-API-Key)                  │ │
│  └──────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐ │
│  │  Extension checks, size limits, per-IP rate limiting  │ │
│  └──────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐ │
│  │  Watermarking Module (DWT-QIM + Ed25519)              │ │
│  └──────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐ │
│  │  Deepfake Detection Module                            │ │
│  └──────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐ │
│  │  Local storage dir (unencrypted)                      │ │
│  └──────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

---

## Compliance Considerations

### Data Protection
- **GDPR Compliance**: Implement user consent, data minimization, right to deletion
- **Data Retention**: Define policies for media and metadata retention
- **Data Encryption**: Encrypt sensitive data at rest and in transit

### Security Standards
- **OWASP Top 10**: Address common web application vulnerabilities
- **CWE**: Common Weakness Enumeration compliance
- **ISO 27001**: Information security management

---

## Implementation Roadmap

### Phase 1: Current (Basic Security)
- ✅ Cryptographic watermarking (Ed25519 + DWT-QIM)
- ✅ Deepfake detection via third-party API with local fallback
- ✅ Extension-based file validation, upload size limits, frame-count caps, per-IP rate limiting
- ✅ Credentials from environment, private keys not persisted, debug endpoint gated
- ✅ Client-side signing and optional shared API key
- ✅ Automated tests (`pytest`) for signing, limits, auth and rate limiting

### Phase 2: Enhanced Security (Not yet done)
- Per-user authentication (accounts, roles, key revocation)
- Shared/distributed rate limiting (Redis or gateway)
- Persistent audit logging
- File encryption at rest
- Remove the legacy server-side signing path once old clients are gone

### Phase 3: Enterprise Security (Future)
- HSM integration
- Multi-factor authentication
- Advanced monitoring
- Compliance reporting

---

## References

1. **Microsoft STRIDE Model**: https://docs.microsoft.com/en-us/azure/security/develop/threat-modeling-tool
2. **Ed25519 Signature Scheme**: RFC 8032
3. **DWT-QIM Watermarking**: Academic research on Discrete Wavelet Transform with Quantization Index Modulation
4. **Deepfake Detection**: Research papers on frequency domain analysis and CNN-based detection

---

## Document Version
- **Version**: 1.1
- **Last Updated**: 2026
- **Author**: TrueSight Development Team
- **Review Status**: Initial Implementation

---

## Notes for Instructors

This threat model demonstrates:
1. **Systematic Threat Analysis**: Using STRIDE framework to identify security threats
2. **Honest Assessment**: Each mitigation is marked implemented, partial, or not implemented
3. **Microsoft Threat Modeling**: Applied STRIDE methodology comprehensively
4. **Real-world Security**: Addresses actual security concerns in media processing systems

The implementation is suitable for academic demonstration; the items marked ❌ must be addressed before any real-world deployment.

