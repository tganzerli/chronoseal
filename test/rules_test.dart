import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:chronoseal/src/cms/signed_data.dart';
import 'package:chronoseal/src/der/der.dart';
import 'package:chronoseal/src/oids.dart';
import 'package:chronoseal/src/tsp/tst_info.dart';
import 'package:test/test.dart';

import 'support.dart';

/// The SignerInfo of a fixture response, parsed with offsets into [bytes].
SignerInfo signerOf(Uint8List tsr) {
  final resp = TimeStampResponse.parse(tsr);
  return SignedData.fromContentInfo(resp.token!).signerInfos.single;
}

/// A copy of [bytes] with the element viewed by [view] changed by [edit] (same length).
Uint8List patched(
    Uint8List bytes, Uint8List view, void Function(Uint8List region) edit) {
  final out = Uint8List.fromList(bytes);
  final region = Uint8List.sublistView(
      out, view.offsetInBytes, view.offsetInBytes + view.length);
  edit(region);
  return out;
}

void main() {
  final base = local('rsa_sha256');

  group('R1 malformedEncoding', () {
    test('trailing byte', () {
      expect(
          () => verifyCase(base, bytes: Uint8List.fromList([...base.bytes, 0])),
          failsWith(VerificationFailure.malformedEncoding));
    });
    test('truncated', () {
      final b = base.bytes;
      expect(
          () => verifyCase(base,
              bytes: Uint8List.sublistView(b, 0, b.length - 1)),
          failsWith(VerificationFailure.malformedEncoding));
    });
    test('outer length re-encoded in a non-minimal long form', () {
      final b = base.bytes;
      expect(b[1], 0x82, reason: 'fixture uses a two-byte length');
      final widened =
          Uint8List.fromList([b[0], 0x83, 0x00, b[2], b[3], ...b.sublist(4)]);
      expect(() => verifyCase(base, bytes: widened),
          failsWith(VerificationFailure.malformedEncoding));
    });
    test('indefinite length', () {
      final b = base.bytes;
      final indefinite =
          Uint8List.fromList([b[0], 0x80, ...b.sublist(4), 0, 0]);
      expect(() => verifyCase(base, bytes: indefinite),
          failsWith(VerificationFailure.malformedEncoding));
    });
  });

  group('R2 notGranted', () {
    test('rejection with status text', () {
      final resp = DerWriter.sequence([
        DerWriter.sequence([
          DerWriter.integer(BigInt.two),
          DerWriter.sequence(
              [DerWriter.tlv(DerTag.utf8String, 'bad request'.codeUnits)]),
        ]),
      ]);
      expect(
        () => verifyCase(base, bytes: resp),
        throwsA(isA<TimeStampVerificationException>()
            .having((e) => e.reason, 'reason', VerificationFailure.notGranted)
            .having((e) => e.message, 'message', contains('bad request'))),
      );
    });
    test('granted without a token', () {
      final resp = DerWriter.sequence([
        DerWriter.sequence([DerWriter.integer(BigInt.zero)])
      ]);
      expect(() => verifyCase(base, bytes: resp),
          failsWith(VerificationFailure.unexpectedContent));
    });
  });

  group('R3 unexpectedContent', () {
    test('encapsulated content is not a TSTInfo', () {
      expect(() => verifyCase(local('wrong_content_type')),
          failsWith(VerificationFailure.unexpectedContent));
    });
    test('two signers', () {
      expect(() => verifyCase(local('two_signers')),
          failsWith(VerificationFailure.unexpectedContent));
    });
  });

  group('R4 messageImprintMismatch', () {
    test('other digest', () {
      final d = Uint8List.fromList(base.digest)..[0] ^= 1;
      expect(() => verifyCase(base, digest: d),
          failsWith(VerificationFailure.messageImprintMismatch));
    });
    test('other hash algorithm', () {
      expect(
          () => verifyCase(base,
              hash: HashAlgorithm.sha384, digest: Uint8List(48)),
          failsWith(VerificationFailure.messageImprintMismatch));
    });
  });

  test('R5 nonceMismatch', () {
    expect(() => verifyCase(base, nonce: base.nonce! + BigInt.one),
        failsWith(VerificationFailure.nonceMismatch));
  });

  group('R6 signedAttributesInvalid', () {
    test('messageDigest attribute altered', () {
      final si = signerOf(base.bytes);
      final md = si.attribute(Oid.messageDigest)!.values.single.content;
      final b = patched(base.bytes, md, (r) => r[0] ^= 1);
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.signedAttributesInvalid));
    });
    test('no signed attributes', () {
      expect(() => verifyCase(local('no_attrs')),
          failsWith(VerificationFailure.signedAttributesInvalid));
    });
  });

  group('R7 signatureInvalid', () {
    test('signer signature altered', () {
      final si = signerOf(base.bytes);
      final b = patched(base.bytes, si.signature, (r) => r[r.length ~/ 2] ^= 1);
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.signatureInvalid));
    });
    test('signed attribute other than messageDigest altered (signingTime)', () {
      final si = signerOf(base.bytes);
      final st = si.attribute(Oid.signingTime)!.values.single.content;
      final b = patched(base.bytes, st,
          (r) => r[r.length - 2] = r[r.length - 2] == 0x30 ? 0x31 : 0x30);
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.signatureInvalid));
    });
    test('intermediate certificate signature altered', () {
      final resp = TimeStampResponse.parse(base.bytes);
      final sd = SignedData.fromContentInfo(resp.token!);
      final inter = sd.certificates
          .firstWhere((c) => !signerOf(base.bytes).identifies(c));
      final interView = Uint8List.sublistView(
        base.bytes,
        indexOf(base.bytes, inter.encoded),
        indexOf(base.bytes, inter.encoded) + inter.encoded.length,
      );
      // Flip a byte of the TBS signature value at the end of the certificate.
      final b = patched(base.bytes, interView, (r) => r[r.length - 10] ^= 1);
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.signatureInvalid));
    });
  });

  group('R8 unsupportedAlgorithm', () {
    test('signer digest algorithm outside the list (sha224)', () {
      final si = signerOf(base.bytes);
      final oid = si.digestAlgorithm.children.first.content;
      expect(oid.last, 0x01, reason: 'id-sha256 ends in 1');
      final b =
          patched(base.bytes, oid, (r) => r[r.length - 1] = 0x04); // id-sha224
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.unsupportedAlgorithm));
    });
    test(
        'signature algorithm outside the list (sha1WithRSA via rsaEncryption + sha1 hint)',
        () {
      final si = signerOf(base.bytes);
      final oid = si.signatureAlgorithm.children.first.content;
      // sha256WithRSAEncryption (…1.1.11) → sha1WithRSAEncryption (…1.1.5).
      final b = patched(base.bytes, oid, (r) => r[r.length - 1] = 0x05);
      expect(() => verifyCase(base, bytes: b),
          failsWith(VerificationFailure.unsupportedAlgorithm));
    });
  });

  group('R9 essCertIdMismatch', () {
    test('ESS names another certificate', () {
      final c = local('ess_swap');
      final a = X509Certificate.fromPem(
              File('${c.dir}/signed_with.pem').readAsStringSync())
          .encoded;
      final bCert = X509Certificate.fromPem(
              File('${c.dir}/swap_in.pem').readAsStringSync())
          .encoded;
      expect(a.length, bCert.length);
      final tok = Uint8List.fromList(c.bytes);
      final at = indexOf(tok, a);
      expect(at, greaterThan(0));
      tok.setRange(at, at + a.length, bCert);
      expect(() => verifyCase(c, bytes: tok),
          failsWith(VerificationFailure.essCertIdMismatch));
      // Control: unswapped, the same token verifies.
      expect(() => verifyCase(c), returnsNormally);
    });
    test('no ESS attribute', () {
      expect(() => verifyCase(local('no_ess')),
          failsWith(VerificationFailure.essCertIdMismatch));
    });
  });

  group('R10 signerCertificateNotFound', () {
    test('token without certificates', () {
      expect(() => verifyCase(local('no_certs')),
          failsWith(VerificationFailure.signerCertificateNotFound));
    });
    test('…verifies when the caller supplies them', () {
      final c = local('no_certs');
      expect(
          verifyCase(c, extra: pem('${c.dir}/certs.pem')).chain, hasLength(3));
    });
  });
}
