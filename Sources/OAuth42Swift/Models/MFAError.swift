import Foundation

struct MFAEnrollmentRequiredResponse: Decodable {
    let requiresEnrollment: Bool

    private enum CodingKeys: String, CodingKey {
        case requiresEnrollment = "requires_enrollment"
    }
}

/// MFA-specific error when MFA code is required
public struct MFARequiredError: Codable {
    public let error: String
    public let errorDescription: String?
    public let mfaRequired: Bool

    enum CodingKeys: String, CodingKey {
        case error
        case errorDescription = "error_description"
        case mfaRequired = "mfa_required"
    }

    private enum LoginResponseKeys: String, CodingKey {
        case requiresMFA = "requires_mfa"
    }

    public init(from decoder: Decoder) throws {
        let legacy = try decoder.container(keyedBy: CodingKeys.self)
        let current = try decoder.container(keyedBy: LoginResponseKeys.self)
        error = try legacy.decode(String.self, forKey: .error)
        errorDescription = try legacy.decodeIfPresent(String.self, forKey: .errorDescription)
        mfaRequired = try current.decodeIfPresent(Bool.self, forKey: .requiresMFA)
            ?? legacy.decode(Bool.self, forKey: .mfaRequired)
    }
}

/// MFA status information
/// Corresponds to mfaStatusResponse.schema.json
public struct MFAStatus: Codable {
    public let enabled: Bool
    public let verifiedAt: Date?
    public let lastUsedAt: Date?
    public let backupCodesRemaining: Int?

    enum CodingKeys: String, CodingKey {
        case enabled
        case verifiedAt = "verified_at"
        case lastUsedAt = "last_used_at"
        case backupCodesRemaining = "backup_codes_remaining"
    }
}
