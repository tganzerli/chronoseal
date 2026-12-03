/// Why a timestamp failed verification. One value per verification rule; the verifier never returns a partial
/// result.
enum VerificationFailure {
  /// R1: the input is not strict DER, or a structure is not the expected shape.
  malformedEncoding,

  /// R2: the TSA did not grant the request (`PKIStatus` other than granted/grantedWithMods).
  notGranted,

  /// R3: the token is not a CMS SignedData over a TSTInfo with exactly one signer.
  unexpectedContent,

  /// R4: the message imprint does not match the digest or hash algorithm the caller expected.
  messageImprintMismatch,

  /// R5: the nonce does not match the one sent in the request.
  nonceMismatch,

  /// R6: signed attributes are missing, or `contentType`/`messageDigest` do not match the TSTInfo.
  signedAttributesInvalid,

  /// R7: a signature (CMS signer or certificate) does not verify.
  signatureInvalid,

  /// R8: a signature or hash algorithm outside the supported list, or inconsistent RSASSA-PSS parameters.
  unsupportedAlgorithm,

  /// R9: the ESS signingCertificate(V2) attribute is missing or does not identify the signer certificate.
  essCertIdMismatch,

  /// R10: the signer certificate named by the SignerIdentifier is not available.
  signerCertificateNotFound,

  /// R11: the signer certificate's extendedKeyUsage is not exactly id-kp-timeStamping, marked critical.
  extendedKeyUsageInvalid,

  /// R12: no chain from the signer certificate to one of the caller's trusted roots.
  untrustedChain,

  /// R13: an issuing certificate is not a CA (basicConstraints, pathLenConstraint, keyUsage).
  invalidIssuer,

  /// R14: a certificate in the chain is not valid at the timestamp's genTime (in an evidence record, also at the
  /// genTime of the next timestamp, or at the time the caller passed for the last one).
  certificateNotValidAtTime,

  /// R15: a certificate carries a critical extension this verifier does not process.
  unknownCriticalExtension,

  /// E1: an evidence record (RFC 4998) is not the expected shape: version other than 1, empty chain, hash values of
  /// the wrong length.
  malformedEvidenceRecord,

  /// E1: an evidence record uses a part this package does not verify: more than one ArchiveTimeStampChain (hash-tree
  /// renewal), cryptoInfos or encryptionInfo.
  unsupportedEvidenceRecord,

  /// E2: the hash algorithm differs between archive timestamps of the chain, between an archive timestamp and its
  /// timestamp, or is missing from the record's digestAlgorithms.
  evidenceHashAlgorithmMismatch,

  /// E3: the first archive timestamp does not cover the data digest the caller expected.
  evidenceDataMismatch,

  /// E4: an archive timestamp does not cover the timestamp of the one before it.
  evidenceChainBroken,

  /// E5: the timestamps of the chain are not in strictly increasing genTime order.
  evidenceTimeOrder,
}

/// Thrown when a timestamp request, response or token does not pass verification.
final class TimeStampVerificationException implements Exception {
  TimeStampVerificationException(this.reason, this.message);

  final VerificationFailure reason;
  final String message;

  @override
  String toString() =>
      'TimeStampVerificationException(${reason.name}): $message';
}

/// Thrown by [TsaClient] when the TSA cannot be reached or answers with something that is not a timestamp reply.
final class TsaTransportException implements Exception {
  TsaTransportException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() =>
      'TsaTransportException${statusCode == null ? '' : '($statusCode)'}: $message';
}
