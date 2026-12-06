// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Outcome of a hash-based signature check. Anything other than
/// Valid is a rejection; the code says which RFC 8554 rule failed.
enum VerifyStatus {
    Valid,
    PublicKeyLength,
    UnsupportedLmsType,
    UnsupportedOtsType,
    SignatureLength,
    OtsTypeMismatch,
    LmsTypeMismatch,
    LeafOutOfRange,
    RootMismatch,
    UnsupportedLevels,
    LevelMismatch
}
