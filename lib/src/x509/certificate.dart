import 'dart:convert';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../algorithms.dart';
import '../der/der.dart';
import '../errors.dart';
import '../oids.dart';

/// One certificate extension, with its value still encoded.
@immutable
final class Extension {
  const Extension(this.oid, this.critical, this.value);

  final String oid;
  final bool critical;

  /// The extnValue OCTET STRING content (the DER of the extension's own structure).
  final Uint8List value;
}

/// An X.509 v3 certificate, read only as far as timestamp verification needs.
final class X509Certificate {
  X509Certificate._({
    required this.encoded,
    required this.tbs,
    required this.signatureAlgorithm,
    required this.signature,
    required this.serialNumber,
    required this.issuer,
    required this.subject,
    required this.notBefore,
    required this.notAfter,
    required this.publicKey,
    required this.extensions,
  });

  /// Parses one DER certificate.
  factory X509Certificate.fromDer(Uint8List der) =>
      X509Certificate._from(DerObject.parse(der));

  /// Parses the first certificate in a PEM text.
  factory X509Certificate.fromPem(String pem) {
    final all = parsePem(pem);
    if (all.isEmpty) {
      throw TimeStampVerificationException(
          VerificationFailure.malformedEncoding, 'no CERTIFICATE block in PEM');
    }
    return all.first;
  }

  /// Parses every CERTIFICATE block in a PEM text, in order.
  static List<X509Certificate> parsePem(String pem) {
    final re = RegExp(
        r'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----');
    return [
      for (final m in re.allMatches(pem))
        X509Certificate.fromDer(
            base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), ''))),
    ];
  }

  factory X509Certificate._from(DerObject cert) {
    final top = cert.expect(DerTag.sequence).children;
    if (top.length != 3) _bad('Certificate must have three fields');
    final tbs = top[0].expect(DerTag.sequence);
    final outerAlg = top[1].expect(DerTag.sequence);
    final signature = top[2].bitStringBytes;

    final f = tbs.children;
    var i = 0;
    if (f.isEmpty) _bad('empty TBSCertificate');
    if (f[0].tag == DerTag.contextConstructed(0)) {
      if (f[0].explicitInner.smallInt != 2) {
        _bad('only X.509 v3 certificates are accepted');
      }
      i++;
    } else {
      _bad('only X.509 v3 certificates are accepted');
    }
    if (f.length < i + 6) _bad('TBSCertificate too short');
    final serial = f[i++].integer;
    final innerAlg = f[i++].expect(DerTag.sequence);
    if (!_bytesEqual(innerAlg.encoded, outerAlg.encoded)) {
      _bad('signature algorithm differs inside and outside TBS');
    }
    final issuer = f[i++].expect(DerTag.sequence);
    final validity = f[i++].expect(DerTag.sequence).children;
    if (validity.length != 2) _bad('bad Validity');
    final subject = f[i++].expect(DerTag.sequence);
    final spki = f[i++];
    final key = PublicKeyInfo.parse(spki);

    final extensions = <Extension>[];
    for (; i < f.length; i++) {
      final t = f[i].tag;
      if (t == DerTag.contextPrimitive(1) || t == DerTag.contextPrimitive(2)) {
        continue; // unique IDs
      }
      if (t != DerTag.contextConstructed(3)) {
        _bad('unexpected field in TBSCertificate');
      }
      if (i != f.length - 1) _bad('extensions must be the last field');
      final seen = <String>{};
      for (final e in f[i].explicitInner.expect(DerTag.sequence).children) {
        final ec = e.expect(DerTag.sequence).children;
        if (ec.length < 2 || ec.length > 3) _bad('bad Extension');
        final oid = ec[0].oid;
        var critical = false;
        if (ec.length == 3) {
          critical = ec[1].boolean;
          if (!critical) _bad('critical=FALSE must be omitted in DER');
        }
        if (!seen.add(oid)) _bad('duplicate extension $oid');
        extensions.add(Extension(oid, critical, ec.last.octets));
      }
    }

    return X509Certificate._(
      encoded: cert.encoded,
      tbs: tbs.encoded,
      signatureAlgorithm: outerAlg,
      signature: signature,
      serialNumber: serial,
      issuer: issuer.encoded,
      subject: subject.encoded,
      notBefore: validity[0].time,
      notAfter: validity[1].time,
      publicKey: key,
      extensions: List.unmodifiable(extensions),
    );
  }

  /// The certificate as it was read.
  final Uint8List encoded;

  /// The signed TBSCertificate bytes.
  final Uint8List tbs;
  final DerObject signatureAlgorithm;
  final Uint8List signature;
  final BigInt serialNumber;

  /// DER of the issuer and subject Names, compared byte for byte.
  final Uint8List issuer;
  final Uint8List subject;
  final DateTime notBefore;
  final DateTime notAfter;
  final PublicKeyInfo publicKey;
  final List<Extension> extensions;

  Extension? extension(String oid) {
    for (final e in extensions) {
      if (e.oid == oid) return e;
    }
    return null;
  }

  bool isValidAt(DateTime t) => !t.isBefore(notBefore) && !t.isAfter(notAfter);

  /// basicConstraints: (cA, pathLenConstraint), or null when the extension is absent.
  (bool, int?)? get basicConstraints {
    final e = extension(Oid.basicConstraints);
    if (e == null) return null;
    final c = DerObject.parse(e.value).expect(DerTag.sequence).children;
    var ca = false;
    int? pathLen;
    var j = 0;
    if (j < c.length && c[j].tag == DerTag.boolean) {
      ca = c[j++].boolean;
      if (!ca) _bad('cA=FALSE must be omitted in DER');
    }
    if (j < c.length) pathLen = c[j++].smallInt;
    if (j != c.length) _bad('bad basicConstraints');
    if (pathLen != null && (!ca || pathLen < 0)) {
      _bad('pathLenConstraint without cA');
    }
    return (ca, pathLen);
  }

  /// keyUsage bits, or null when the extension is absent. Bit 5 is keyCertSign.
  List<bool>? get keyUsage {
    final e = extension(Oid.keyUsage);
    if (e == null) return null;
    return DerObject.parse(e.value).namedBits;
  }

  /// extendedKeyUsage purposes, or null when the extension is absent.
  List<String>? get extendedKeyUsage {
    final e = extension(Oid.extKeyUsage);
    if (e == null) return null;
    final c = DerObject.parse(e.value).expect(DerTag.sequence).children;
    if (c.isEmpty) _bad('empty extendedKeyUsage');
    return [for (final p in c) p.oid];
  }

  /// subjectKeyIdentifier, or null when absent.
  Uint8List? get subjectKeyIdentifier {
    final e = extension(Oid.subjectKeyIdentifier);
    return e == null ? null : DerObject.parse(e.value).octets;
  }

  /// Verifies this certificate's signature with [issuerKey]; throws on failure.
  void verifySignedBy(PublicKeyInfo issuerKey) => verifySignature(
        sigAlg: signatureAlgorithm,
        data: tbs,
        signature: signature,
        key: issuerKey,
        what: 'certificate serial $serialNumber',
      );

  @override
  bool operator ==(Object other) =>
      other is X509Certificate && _bytesEqual(encoded, other.encoded);

  @override
  int get hashCode => Object.hashAll(encoded.take(64));
}

Never _bad(String message) => throw TimeStampVerificationException(
    VerificationFailure.malformedEncoding, message);

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

@internal
bool bytesEqual(List<int> a, List<int> b) => _bytesEqual(a, b);
