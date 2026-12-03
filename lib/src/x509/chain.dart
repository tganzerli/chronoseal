import '../errors.dart';
import '../oids.dart';
import 'certificate.dart';

/// Extensions this verifier processes; any other extension marked critical rejects the certificate (R15).
const Set<String> _processedExtensions = {
  Oid.basicConstraints,
  Oid.keyUsage,
  Oid.extKeyUsage,
  Oid.subjectKeyIdentifier,
  Oid.authorityKeyIdentifier,
  Oid.subjectAltName,
};

const int _maxDepth = 8;
const int _maxSignatureChecks = 64;

/// Builds and validates the path from [leaf] to one of [roots], using [intermediates] (normally the certificates
/// carried in the token, never trusted on their own) and checking every certificate at [at] and at each time in
/// [alsoAt] (an evidence record requires a timestamp's path to be valid also when the next timestamp was made).
///
/// Returns the path, leaf first and the trusted root last.
List<X509Certificate> buildChain({
  required X509Certificate leaf,
  required List<X509Certificate> intermediates,
  required List<X509Certificate> roots,
  required DateTime at,
  List<DateTime> alsoAt = const [],
}) {
  if (roots.isEmpty) {
    throw TimeStampVerificationException(
        VerificationFailure.untrustedChain, 'no trusted roots were given');
  }
  TimeStampVerificationException? signatureFailure;

  // Bounds the work a hostile token can cause: certificates already shown not to lead to a root are not explored
  // again, each (certificate, issuer) signature is checked once, and the number of checks is capped.
  final deadEnds = <X509Certificate>{};
  final verified = <(X509Certificate, X509Certificate), bool>{};
  var checks = 0;
  var depthCuts = 0;
  TimeStampVerificationException? lastSignatureFailure;

  bool signedBy(X509Certificate cert, X509Certificate issuer) {
    final key = (cert, issuer);
    final cached = verified[key];
    if (cached != null) return cached;
    if (++checks > _maxSignatureChecks) {
      throw TimeStampVerificationException(VerificationFailure.untrustedChain,
          'chain search gave up after $_maxSignatureChecks signature checks');
    }
    var ok = false;
    try {
      cert.verifySignedBy(issuer.publicKey);
      ok = true;
    } on TimeStampVerificationException catch (e) {
      // A wrong signature, or a candidate whose key type cannot have signed it (e.g. a rolled-over CA with the
      // same name): not this issuer, keep looking.
      if (e.reason == VerificationFailure.signatureInvalid) {
        lastSignatureFailure = e;
      }
      if (e.reason != VerificationFailure.signatureInvalid &&
          e.reason != VerificationFailure.unsupportedAlgorithm) {
        rethrow;
      }
    }
    return verified[key] = ok;
  }

  List<X509Certificate>? search(List<X509Certificate> path) {
    final current = path.last;
    if (roots.contains(current)) return path;
    if (deadEnds.contains(current)) return null;
    if (path.length > _maxDepth) {
      depthCuts++;
      return null;
    }
    final cutsBefore = depthCuts;
    var anyIssuerVerified = false;
    TimeStampVerificationException? failureHere;
    for (final candidate in [...roots, ...intermediates]) {
      if (path.contains(candidate)) continue;
      if (!bytesEqual(candidate.subject, current.issuer)) continue;
      lastSignatureFailure = null;
      if (!signedBy(current, candidate)) {
        failureHere ??= lastSignatureFailure;
        continue;
      }
      anyIssuerVerified = true;
      final found = search([...path, candidate]);
      if (found != null) return found;
    }
    // Report a signature failure only where it alone blocked the path (no issuer of this name verified). When some
    // same-name issuer did verify and still led nowhere, e.g. an impostor of a trusted root, the chain is untrusted.
    // A self-issued certificate that no trusted issuer verifies is an impostor root (same name, other key), not a
    // broken signature: that is reported as an untrusted chain.
    final selfIssued = bytesEqual(current.subject, current.issuer);
    if (!anyIssuerVerified && failureHere != null && !selfIssued) {
      signatureFailure ??= failureHere;
    }
    // A certificate whose exploration was cut by the depth limit may still lead to a root by a shorter path.
    if (depthCuts == cutsBefore) deadEnds.add(current);
    return null;
  }

  final path = search([leaf]);
  if (path == null) {
    throw signatureFailure ??
        TimeStampVerificationException(
          VerificationFailure.untrustedChain,
          'no chain from the signer certificate to a trusted root',
        );
  }

  for (final cert in path) {
    for (final e in cert.extensions) {
      if (e.critical && !_processedExtensions.contains(e.oid)) {
        throw TimeStampVerificationException(
          VerificationFailure.unknownCriticalExtension,
          'certificate serial ${cert.serialNumber} has unprocessed critical extension ${e.oid}',
        );
      }
    }
    for (final t in [at, ...alsoAt]) {
      if (!cert.isValidAt(t)) {
        throw TimeStampVerificationException(
          VerificationFailure.certificateNotValidAtTime,
          'certificate serial ${cert.serialNumber} is valid from ${cert.notBefore} to ${cert.notAfter}, '
          'not at $t',
        );
      }
    }
  }

  // Every certificate above the leaf issues certificates: cA, pathLenConstraint and keyCertSign.
  for (var i = 1; i < path.length; i++) {
    final issuer = path[i];
    final bc = issuer.basicConstraints;
    final isRoot = i == path.length - 1;
    if (bc == null) {
      if (isRoot) {
        continue; // a pinned trust anchor without basicConstraints is trusted by the caller's choice
      }
      throw TimeStampVerificationException(
        VerificationFailure.invalidIssuer,
        'issuing certificate serial ${issuer.serialNumber} has no basicConstraints',
      );
    }
    final (ca, pathLen) = bc;
    if (!ca) {
      throw TimeStampVerificationException(
        VerificationFailure.invalidIssuer,
        'issuing certificate serial ${issuer.serialNumber} is not a CA',
      );
    }
    final below =
        i - 1; // intermediate certificates between this issuer and the leaf
    if (pathLen != null && below > pathLen) {
      throw TimeStampVerificationException(
        VerificationFailure.invalidIssuer,
        'issuing certificate serial ${issuer.serialNumber} allows $pathLen intermediates below it, path has $below',
      );
    }
    final ku = issuer.keyUsage;
    if (ku != null && (ku.length <= 5 || !ku[5])) {
      throw TimeStampVerificationException(
        VerificationFailure.invalidIssuer,
        'issuing certificate serial ${issuer.serialNumber} lacks keyCertSign',
      );
    }
  }
  return path;
}
