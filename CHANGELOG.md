## 0.2.0

- RFC 4998 evidence records for one data object: `EvidenceRecord` (from an existing timestamp, timestamp renewal,
  DER encoding) and `EvidenceRecordVerifier`, which checks each timestamp's path at the next timestamp's genTime.
  Hash-tree renewal is not supported.
- `VerificationFailure` gains six values for evidence records: an exhaustive `switch` over it needs new cases.

## 0.1.0

- Initial release: `TimeStampRequest`, offline `TimeStampVerifier` (RFC 3161, RFC 5652, RFC 5816, RFC 5280) and
  `TsaClient` over `dart:io`. No revocation checking.
