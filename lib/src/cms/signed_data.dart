import 'dart:typed_data';

import '../algorithms.dart';
import '../der/der.dart';
import '../errors.dart';
import '../oids.dart';
import '../x509/certificate.dart';

Never _bad(String m) => throw TimeStampVerificationException(
    VerificationFailure.malformedEncoding, m);
Never _content(String m) => throw TimeStampVerificationException(
    VerificationFailure.unexpectedContent, m);

/// A CMS SignedData (RFC 5652 §5) as carried in a timestamp token.
final class SignedData {
  SignedData._(
      this.eContentType, this.eContent, this.certificates, this.signerInfos);

  /// Reads a ContentInfo and requires it to be a SignedData.
  factory SignedData.fromContentInfo(DerObject contentInfo) {
    final ci = contentInfo.expect(DerTag.sequence).children;
    if (ci.length != 2) _bad('bad ContentInfo');
    if (ci[0].oid != Oid.signedData) {
      _content('token content type is ${ci[0].oid}, not signedData');
    }
    final sd = ci[1]
        .expect(DerTag.contextConstructed(0))
        .explicitInner
        .expect(DerTag.sequence)
        .children;
    if (sd.length < 4) _bad('SignedData too short');
    var i = 0;
    sd[i++].integer; // version: not used for decisions
    sd[i++].expect(DerTag.set);
    final encap = sd[i++].expect(DerTag.sequence).children;
    if (encap.isEmpty || encap.length > 2) _bad('bad EncapsulatedContentInfo');
    final eContentType = encap[0].oid;
    if (encap.length != 2) {
      _content('timestamp token without encapsulated content');
    }
    final eContent =
        encap[1].expect(DerTag.contextConstructed(0)).explicitInner.octets;

    final certs = <X509Certificate>[];
    if (i < sd.length && sd[i].tag == DerTag.contextConstructed(0)) {
      for (final c in sd[i++].children) {
        if (c.tag != DerTag.sequence) {
          continue; // other certificate formats are not used for verification
        }
        try {
          certs.add(X509Certificate.fromDer(c.encoded));
        } on TimeStampVerificationException catch (e) {
          // A certificate whose key this verifier does not support cannot be in an accepted path; skip it rather
          // than reject the token (it may be an unrelated certificate the TSA includes).
          if (e.reason != VerificationFailure.unsupportedAlgorithm) rethrow;
        }
      }
    }
    if (i < sd.length && sd[i].tag == DerTag.contextConstructed(1)) {
      i++; // CRLs: revocation is out of scope
    }
    if (i != sd.length - 1) _bad('unexpected fields in SignedData');
    final signerInfos = [
      for (final s in sd[i].expect(DerTag.set).children) SignerInfo._(s)
    ];
    return SignedData._(eContentType, eContent, List.unmodifiable(certs),
        List.unmodifiable(signerInfos));
  }

  final String eContentType;

  /// The encapsulated content octets (the DER of the TSTInfo).
  final Uint8List eContent;
  final List<X509Certificate> certificates;
  final List<SignerInfo> signerInfos;
}

/// An attribute with its values (RFC 5652 §5.3).
final class Attribute {
  Attribute(this.type, this.values);
  final String type;
  final List<DerObject> values;
}

/// One SignerInfo (RFC 5652 §5.3).
final class SignerInfo {
  SignerInfo._(DerObject obj) {
    final f = obj.expect(DerTag.sequence).children;
    if (f.length < 5) _bad('SignerInfo too short');
    var i = 0;
    f[i++].integer; // version
    final sid = f[i++];
    if (sid.tag == DerTag.sequence) {
      final c = sid.children;
      if (c.length != 2) _bad('bad IssuerAndSerialNumber');
      sidIssuer = c[0].expect(DerTag.sequence).encoded;
      sidSerial = c[1].integer;
    } else if (sid.tag == DerTag.contextPrimitive(0)) {
      sidKeyIdentifier = sid.content;
    } else {
      _bad('bad SignerIdentifier');
    }
    digestAlgorithm = f[i++];
    if (f[i].tag == DerTag.contextConstructed(0)) {
      final raw = f[i++];
      // The signature covers the DER of the attributes with an explicit SET OF tag (RFC 5652 §5.4).
      signedAttributesForSignature = Uint8List.fromList(raw.encoded)
        ..[0] = DerTag.set;
      final seen = <String>{};
      final attrs = <Attribute>[];
      for (final a in raw.children) {
        final ac = a.expect(DerTag.sequence).children;
        if (ac.length != 2) _bad('bad Attribute');
        final type = ac[0].oid;
        if (!seen.add(type)) {
          throw TimeStampVerificationException(
              VerificationFailure.signedAttributesInvalid,
              'repeated attribute $type');
        }
        attrs.add(Attribute(type, ac[1].expect(DerTag.set).children));
      }
      signedAttributes = List.unmodifiable(attrs);
    }
    if (i + 2 > f.length) _bad('SignerInfo too short');
    signatureAlgorithm = f[i++];
    signature = f[i++].octets;
    if (i < f.length && f[i].tag == DerTag.contextConstructed(1)) {
      i++; // unsigned attributes
    }
    if (i != f.length) _bad('unexpected fields in SignerInfo');
  }

  Uint8List? sidIssuer;
  BigInt? sidSerial;
  Uint8List? sidKeyIdentifier;
  late final DerObject digestAlgorithm;
  List<Attribute>? signedAttributes;
  Uint8List? signedAttributesForSignature;
  late final DerObject signatureAlgorithm;
  late final Uint8List signature;

  Attribute? attribute(String type) {
    for (final a in signedAttributes ?? const <Attribute>[]) {
      if (a.type == type) return a;
    }
    return null;
  }

  /// Whether [cert] is the one named by the SignerIdentifier.
  bool identifies(X509Certificate cert) {
    final skid = sidKeyIdentifier;
    if (skid != null) {
      final s = cert.subjectKeyIdentifier;
      return s != null && bytesEqual(s, skid);
    }
    return bytesEqual(cert.issuer, sidIssuer!) &&
        cert.serialNumber == sidSerial;
  }
}

Never _ess(String m) => throw TimeStampVerificationException(
    VerificationFailure.essCertIdMismatch, m);

/// Checks the ESS signing-certificate attributes against [signer] (RFC 5816, RFC 5035, RFC 2634).
///
/// At least one of signingCertificateV2 and signingCertificate must be present; every one present must name the
/// signer certificate in its first ESSCertID, by hash and, when given, by issuer and serial number.
void checkEssCertId(SignerInfo si, X509Certificate signer) {
  final v2 = si.attribute(Oid.signingCertificateV2);
  final v1 = si.attribute(Oid.signingCertificate);
  if (v2 == null && v1 == null) {
    _ess('neither signingCertificateV2 nor signingCertificate is present');
  }
  if (v2 != null) {
    final first = _firstCertId(v2);
    final f = first.children;
    var j = 0;
    var hash = HashAlgorithm.sha256; // DEFAULT id-sha256
    if (f.isNotEmpty && f[0].tag == DerTag.sequence) {
      hash = readHashAlgorithm(f[j++]);
    }
    if (j >= f.length) _bad('ESSCertIDv2 without certHash');
    final certHash = f[j++].octets;
    if (!bytesEqual(certHash, hash.hash(signer.encoded))) {
      _ess('signingCertificateV2 hash does not match the signer');
    }
    if (j < f.length) _checkIssuerSerial(f[j++], signer);
    if (j != f.length) _bad('bad ESSCertIDv2');
  }
  if (v1 != null) {
    final f = _firstCertId(v1).children;
    if (f.isEmpty) _bad('ESSCertID without certHash');
    if (!bytesEqual(f[0].octets, sha1(signer.encoded))) {
      _ess('signingCertificate hash does not match the signer');
    }
    if (f.length > 1) _checkIssuerSerial(f[1], signer);
    if (f.length > 2) _bad('bad ESSCertID');
  }
}

DerObject _firstCertId(Attribute a) {
  if (a.values.length != 1) {
    _ess('signing-certificate attribute must have one value');
  }
  final sc = a.values.single.expect(DerTag.sequence).children;
  if (sc.isEmpty) _bad('empty SigningCertificate');
  final certs = sc[0].expect(DerTag.sequence).children;
  if (certs.isEmpty) _ess('signing-certificate attribute names no certificate');
  return certs.first.expect(DerTag.sequence);
}

void _checkIssuerSerial(DerObject issuerSerial, X509Certificate signer) {
  final c = issuerSerial.expect(DerTag.sequence).children;
  if (c.length < 2) _bad('bad IssuerSerial');
  if (c[1].integer != signer.serialNumber) {
    _ess('ESS issuerSerial serial does not match the signer');
  }
  final names = c[0].expect(DerTag.sequence).children;
  final dirNames = [
    for (final n in names)
      if (n.tag == DerTag.contextConstructed(4)) n.explicitInner.encoded,
  ];
  if (dirNames.isEmpty || !dirNames.any((d) => bytesEqual(d, signer.issuer))) {
    _ess('ESS issuerSerial issuer does not match the signer');
  }
}
