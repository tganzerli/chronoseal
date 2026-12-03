import 'dart:typed_data';

import 'algorithms.dart';
import 'cms/signed_data.dart';
import 'der/der.dart';
import 'errors.dart';
import 'oids.dart';
import 'tsp/tst_info.dart';
import 'x509/certificate.dart';
import 'x509/chain.dart';

/// A timestamp that passed every verification rule.
final class VerifiedTimeStamp {
  VerifiedTimeStamp._(this.info, this.chain);

  final TstInfo info;

  /// The certification path, TSA certificate first and the caller's trusted root last.
  final List<X509Certificate> chain;

  DateTime get genTime => info.genTime;
  String get policy => info.policy;
  BigInt get serialNumber => info.serialNumber;
  Duration? get accuracy => info.accuracy;
  X509Certificate get tsaCertificate => chain.first;

  /// The earliest notAfter in the chain: after it, this timestamp can no longer be re-verified as valid at genTime
  /// by a verifier that also checks the present, and evidence renewal (RFC 4998) should have happened before.
  DateTime get chainNotAfter =>
      chain.map((c) => c.notAfter).reduce((a, b) => a.isBefore(b) ? a : b);
}

/// Verifies RFC 3161 timestamps offline, against trust anchors chosen by the caller.
///
/// Does **not** check revocation (OCSP/CRL), the TSA policy, or genTime against any clock: [VerifiedTimeStamp]
/// exposes them for the caller to decide.
final class TimeStampVerifier {
  TimeStampVerifier({required List<X509Certificate> trustedRoots})
      : trustedRoots = List.unmodifiable(trustedRoots) {
    if (trustedRoots.isEmpty) {
      throw ArgumentError.value(
          trustedRoots, 'trustedRoots', 'must not be empty');
    }
  }

  final List<X509Certificate> trustedRoots;

  /// Verifies a whole TimeStampResp (the `.tsr` a TSA returns).
  VerifiedTimeStamp verifyResponse(
    Uint8List responseDer, {
    required Uint8List digest,
    HashAlgorithm hashAlgorithm = HashAlgorithm.sha256,
    BigInt? nonce,
    List<X509Certificate> extraCertificates = const [],
  }) {
    final resp = TimeStampResponse.parse(responseDer);
    final s = resp.status;
    if (s.status != PkiStatus.granted &&
        s.status != PkiStatus.grantedWithMods) {
      throw TimeStampVerificationException(
        VerificationFailure.notGranted,
        'TSA answered ${s.status.name}${s.statusText.isEmpty ? '' : ': ${s.statusText.join('; ')}'}',
      );
    }
    final token = resp.token;
    if (token == null) {
      throw TimeStampVerificationException(
          VerificationFailure.unexpectedContent,
          'granted response without a token');
    }
    return _verifyToken(
        token, digest, hashAlgorithm, nonce, extraCertificates, const []);
  }

  /// Verifies a bare timestamp token (the ContentInfo inside a TimeStampResp).
  VerifiedTimeStamp verifyToken(
    Uint8List tokenDer, {
    required Uint8List digest,
    HashAlgorithm hashAlgorithm = HashAlgorithm.sha256,
    BigInt? nonce,
    List<X509Certificate> extraCertificates = const [],
  }) =>
      _verifyToken(DerObject.parse(tokenDer), digest, hashAlgorithm, nonce,
          extraCertificates, const []);

  VerifiedTimeStamp _verifyToken(
    DerObject token,
    Uint8List digest,
    HashAlgorithm hashAlgorithm,
    BigInt? nonce,
    List<X509Certificate> extra,
    List<DateTime> chainAlsoAt,
  ) {
    // R3: SignedData over a TSTInfo, one signer.
    final sd = SignedData.fromContentInfo(token);
    if (sd.eContentType != Oid.tstInfo) {
      throw TimeStampVerificationException(
          VerificationFailure.unexpectedContent,
          'eContentType is ${sd.eContentType}');
    }
    if (sd.signerInfos.length != 1) {
      throw TimeStampVerificationException(
        VerificationFailure.unexpectedContent,
        'expected exactly one SignerInfo, got ${sd.signerInfos.length}',
      );
    }
    final si = sd.signerInfos.single;
    final tst = TstInfo.parse(sd.eContent);

    // R4: message imprint.
    if (tst.hashAlgorithm != hashAlgorithm ||
        !bytesEqual(tst.hashedMessage, digest)) {
      throw TimeStampVerificationException(
        VerificationFailure.messageImprintMismatch,
        'the token does not stamp the expected ${hashAlgorithm.name} digest',
      );
    }
    // R5: nonce.
    if (nonce != null && tst.nonce != nonce) {
      throw TimeStampVerificationException(VerificationFailure.nonceMismatch,
          'nonce ${tst.nonce} differs from $nonce');
    }

    // R6: signed attributes.
    final digestAlg = readHashAlgorithm(si.digestAlgorithm);
    final signedAttrs = si.signedAttributesForSignature;
    if (signedAttrs == null) {
      throw TimeStampVerificationException(
          VerificationFailure.signedAttributesInvalid, 'no signed attributes');
    }
    final ct = si.attribute(Oid.contentType);
    if (ct == null ||
        ct.values.length != 1 ||
        ct.values.single.oid != Oid.tstInfo) {
      throw TimeStampVerificationException(
        VerificationFailure.signedAttributesInvalid,
        'contentType attribute missing or not id-ct-TSTInfo',
      );
    }
    final md = si.attribute(Oid.messageDigest);
    if (md == null ||
        md.values.length != 1 ||
        !bytesEqual(md.values.single.octets, digestAlg.hash(sd.eContent))) {
      throw TimeStampVerificationException(
        VerificationFailure.signedAttributesInvalid,
        'messageDigest attribute missing or not the digest of the TSTInfo',
      );
    }

    // R10: the signer certificate.
    final pool = [...sd.certificates, ...extra];
    final signer = pool.where(si.identifies).firstOrNull;
    if (signer == null) {
      throw TimeStampVerificationException(
        VerificationFailure.signerCertificateNotFound,
        'the signer certificate is neither in the token nor among the extra certificates',
      );
    }

    // R7, R8: the CMS signature over the original signed-attribute bytes.
    verifySignature(
      sigAlg: si.signatureAlgorithm,
      data: signedAttrs,
      signature: si.signature,
      key: signer.publicKey,
      what: 'timestamp signer',
      digestHint: digestAlg,
    );

    // R9: ESS signing certificate.
    checkEssCertId(si, signer);

    // R11: extendedKeyUsage exactly id-kp-timeStamping, critical (RFC 3161 §2.3).
    final eku = signer.extension(Oid.extKeyUsage);
    final purposes = signer.extendedKeyUsage;
    if (eku == null ||
        !eku.critical ||
        purposes == null ||
        purposes.length != 1 ||
        purposes.single != Oid.timeStamping) {
      throw TimeStampVerificationException(
        VerificationFailure.extendedKeyUsageInvalid,
        'the signer certificate must have extendedKeyUsage id-kp-timeStamping only, marked critical',
      );
    }

    // R12–R15: the chain, at genTime (and at the evidence-record times, when given).
    final chain = buildChain(
        leaf: signer,
        intermediates: pool,
        roots: trustedRoots,
        at: tst.genTime,
        alsoAt: chainAlsoAt);
    return VerifiedTimeStamp._(tst, List.unmodifiable(chain));
  }
}

/// Package-internal (not exported): [TimeStampVerifier.verifyToken] over an already parsed token, with the
/// certification path also required to be valid at each time in [chainAlsoAt].
VerifiedTimeStamp verifyTokenAlsoAt(
  TimeStampVerifier verifier,
  DerObject token, {
  required Uint8List digest,
  required HashAlgorithm hashAlgorithm,
  required List<DateTime> chainAlsoAt,
}) =>
    verifier._verifyToken(
        token, digest, hashAlgorithm, null, const [], chainAlsoAt);
