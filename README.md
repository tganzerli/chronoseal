# chronoseal

RFC 3161 timestamps in pure Dart: build a request, send it to a Time-Stamp Authority (TSA), and verify the response
**offline**, against trust anchors that **you** pin. No FFI, no Flutter, no OpenSSL; runs in the Dart VM, in AOT
binaries (`dart compile exe`), and, for verification, on the web.

```dart
import 'dart:typed_data';

import 'package:chronoseal/io.dart';

Future<void> stamp(Uint8List sha256Digest, String digicertRootPem) async {
  final request = TimeStampRequest(digest: sha256Digest, nonce: TimeStampRequest.randomNonce());
  final tsr = await TsaClient(Uri.parse('http://timestamp.digicert.com')).request(request);

  final verifier = TimeStampVerifier(trustedRoots: [X509Certificate.fromPem(digicertRootPem)]);
  final ts = verifier.verifyResponse(tsr, digest: sha256Digest, nonce: request.nonce);
  print('${ts.genTime} by ${ts.policy}; renew evidence before ${ts.chainNotAfter}');
  // Store `tsr` next to the data: it verifies again later with the same call, without the nonce.
}
```

`package:chronoseal/chronoseal.dart` has no `dart:io`; `package:chronoseal/io.dart` adds the HTTP client.

## What is verified

Verification either returns a `VerifiedTimeStamp` or throws `TimeStampVerificationException` with one `reason`
per rule. It never returns a partial result.

| Reason | Rule |
|---|---|
| `malformedEncoding` | strict DER in every field the rules read: definite minimal lengths, no trailing bytes, minimal integers, DER booleans and times |
| `notGranted` | `PKIStatus` is granted or grantedWithMods (the TSA's status text is in the message) |
| `unexpectedContent` | a CMS SignedData over a TSTInfo, with exactly one signer |
| `messageImprintMismatch` | the stamped digest and hash algorithm are the ones you expected |
| `nonceMismatch` | the nonce matches, when you pass it |
| `signedAttributesInvalid` | `contentType` is id-ct-TSTInfo and `messageDigest` is the digest of the TSTInfo |
| `signatureInvalid` | the signature over the **original** signed-attribute bytes, and every certificate signature in the chain |
| `unsupportedAlgorithm` | RSA PKCS#1 v1.5 or PSS (≥ 2048 bits), ECDSA P-256/P-384, SHA-256/384/512 |
| `essCertIdMismatch` | ESS `signingCertificateV2` or `signingCertificate` names the signer certificate (hash, issuer and serial) |
| `signerCertificateNotFound` | the signer certificate is in the token or among `extraCertificates` |
| `extendedKeyUsageInvalid` | the TSA certificate has extendedKeyUsage `id-kp-timeStamping` only, marked critical |
| `untrustedChain` | a path to one of **your** roots; roots carried in the token are never trusted |
| `invalidIssuer` | issuers are CAs (`basicConstraints`), within `pathLenConstraint`, with `keyCertSign` when keyUsage is present |
| `certificateNotValidAtTime` | every certificate in the path is valid **at genTime** |
| `unknownCriticalExtension` | no certificate carries a critical extension this verifier does not process |

## What is not verified

- **Revocation (OCSP/CRL) is not checked.** A TSA key compromised and revoked after the fact is not detected.
- **The TSA policy** is returned (`policy`), not enforced: compare it if your use requires one.
- **genTime against a clock or another event** is yours to compare (e.g. `genTime ≥ the time your record was made`).
- **Unsigned bookkeeping** (SignedData and SignerInfo versions, the `digestAlgorithms` set, unsigned attributes, CRLs)
  is parsed for shape but not interpreted.
- **No trust anchors are bundled.** Pin the root of each TSA you use, and check its fingerprint when you do.

`chainNotAfter` is the earliest expiry in the path. Long-term evidence must be renewed before it (RFC 4998); this
package does not do renewal yet.

## Tested against

- A local TSA built with the OpenSSL CLI (`tool/make_fixtures.sh`), with one negative fixture per rule.
- Responses recorded from DigiCert, GlobalSign and Sectigo (`tool/fetch_real_fixtures.sh`), verified offline.
  Sectigo signs with ESS v1 listing the signer and its path, cross-certified to USERTrust; it verifies.
- `openssl ts -verify` agrees with the suite on every positive fixture and on the negative ones it checks
  (`tool/crosscheck_openssl.sh`).
- Hostile input: byte mutations of every fixture, deep nesting, and a chain of certificates that sign each other end
  in `TimeStampVerificationException`, never in another error, and quickly.

The suite reads recorded fixtures only; it needs neither network nor OpenSSL.

## License

MIT.
