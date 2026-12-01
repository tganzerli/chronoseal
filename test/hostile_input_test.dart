import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:chronoseal/src/algorithms.dart';
import 'package:chronoseal/src/cms/signed_data.dart';
import 'package:chronoseal/src/der/der.dart';
import 'package:chronoseal/src/oids.dart';
import 'package:chronoseal/src/tsp/tst_info.dart';
import 'package:test/test.dart';

import 'support.dart';

/// Verification of hostile input must end in a result or a [TimeStampVerificationException], never in another
/// error, and must not take long.
void main() {
  group('mutated fixtures only ever throw TimeStampVerificationException', () {
    for (final name in [
      'rsa_sha256',
      'ecdsa_p384',
      'rsa_pss_chain',
      'rsa_ess_v1'
    ]) {
      test(name, () {
        final c = local(name);
        final original = c.bytes;
        final reference = verifyCase(c);
        final leaked = <String>[];
        var accepted = 0;
        // Every 3rd byte, two mutations each (one bit, the whole byte): deterministic, covers every structure.
        for (var i = 0; i < original.length; i += 3) {
          for (final mask in [0x01, 0xff]) {
            final b = Uint8List.fromList(original)..[i] ^= mask;
            try {
              final got = verifyCase(c, bytes: b);
              accepted++;
              // An accepted mutation must not change anything a rule reads.
              if (got.genTime != reference.genTime ||
                  got.serialNumber != reference.serialNumber ||
                  got.policy != reference.policy ||
                  got.chain.length != reference.chain.length ||
                  !List.generate(got.chain.length,
                          (k) => got.chain[k] == reference.chain[k])
                      .every((x) => x)) {
                leaked.add(
                    'byte $i ^ 0x${mask.toRadixString(16)}: accepted with a different result');
              }
            } on TimeStampVerificationException {
              // expected
            } catch (e) {
              leaked.add(
                  'byte $i ^ 0x${mask.toRadixString(16)}: ${e.runtimeType}: $e');
            }
          }
        }
        expect(leaked, isEmpty);
        // Accepted mutations may only touch bytes no rule reads (unsigned SignedData/SignerInfo bookkeeping);
        // they are few compared with the mutations tried.
        expect(accepted, lessThan(original.length ~/ 10),
            reason: '$accepted mutations accepted');
      });
    }
  });

  test('deep nesting is rejected, not a stack overflow', () {
    var b = Uint8List(0);
    for (var i = 0; i < 10000; i++) {
      b = DerWriter.sequence([b]);
    }
    expect(() => verifyCase(local('rsa_sha256'), bytes: b),
        failsWith(VerificationFailure.malformedEncoding));
  });

  test(
      'a chain bomb (10 self-issued certificates signing each other) is rejected quickly',
      () {
    final sw = Stopwatch()..start();
    expect(() => verifyCase(local('chain_bomb')),
        failsWith(VerificationFailure.untrustedChain));
    expect(sw.elapsed, lessThan(const Duration(seconds: 5)));
  });

  test(
      'an impostor root with the trusted name but another key is untrustedChain',
      () {
    expect(
      () => verifyCase(local('impostor_root')),
      throwsA(isA<TimeStampVerificationException>().having(
        (e) => e.reason,
        'reason',
        VerificationFailure.untrustedChain,
      )),
    );
  });

  group('signature negatives beyond RSA PKCS#1', () {
    test('ECDSA signer signature altered', () {
      final c = local('ecdsa_p384');
      final si =
          SignedData.fromContentInfo(TimeStampResponse.parse(c.bytes).token!)
              .signerInfos
              .single;
      // Change s (the last INTEGER of the DER signature) keeping the encoding valid.
      final b = Uint8List.fromList(c.bytes);
      final end = si.signature.offsetInBytes + si.signature.length;
      b[end - 1] ^= 0x01;
      expect(() => verifyCase(c, bytes: b),
          failsWith(VerificationFailure.signatureInvalid));
    });
    test(
        'PSS certificate signature replaced by a value larger than the modulus',
        () {
      final c = local('rsa_pss_chain');
      final sd =
          SignedData.fromContentInfo(TimeStampResponse.parse(c.bytes).token!);
      final b = Uint8List.fromList(c.bytes);
      for (final cert in sd.certificates) {
        if (cert.signatureAlgorithm.children.first.oid == Oid.rsassaPss) {
          final at = cert.signature.offsetInBytes;
          b.fillRange(at, at + 256, 0xff);
        }
      }
      expect(() => verifyCase(c, bytes: b),
          failsWith(VerificationFailure.signatureInvalid));
    });
  });

  test('a rejection with non-UTF-8 status text is still notGranted', () {
    final resp = DerWriter.sequence([
      DerWriter.sequence([
        DerWriter.integer(BigInt.two),
        DerWriter.sequence([
          DerWriter.tlv(DerTag.utf8String, [0xff, 0xfe])
        ]),
      ]),
    ]);
    expect(() => verifyCase(local('rsa_sha256'), bytes: resp),
        failsWith(VerificationFailure.notGranted));
  });

  group('key limits', () {
    Uint8List spki(String algOid, Uint8List? param, Uint8List key) =>
        DerWriter.sequence([
          DerWriter.sequence([DerWriter.oid(algOid), if (param != null) param]),
          DerWriter.tlv(DerTag.bitString, [0, ...key]),
        ]);
    Uint8List rsa(BigInt n, BigInt e) => spki(
        Oid.rsaEncryption,
        DerWriter.tlv(DerTag.nullValue, []),
        DerWriter.sequence([DerWriter.integer(n), DerWriter.integer(e)]));
    final n2048 = (BigInt.one << 2047) + BigInt.from(12345);

    test('RSA modulus below 2048 bits', () {
      expect(
          () => PublicKeyInfo.parse(DerObject.parse(
              rsa((BigInt.one << 1023) + BigInt.one, BigInt.from(65537)))),
          failsWith(VerificationFailure.unsupportedAlgorithm));
    });
    test('RSA modulus above 16384 bits', () {
      expect(
          () => PublicKeyInfo.parse(DerObject.parse(
              rsa((BigInt.one << 16400) + BigInt.one, BigInt.from(65537)))),
          failsWith(VerificationFailure.unsupportedAlgorithm));
    });
    for (final e in [
      BigInt.one,
      BigInt.from(65536),
      (BigInt.one << 300) + BigInt.one
    ]) {
      test('RSA exponent $e', () {
        expect(() => PublicKeyInfo.parse(DerObject.parse(rsa(n2048, e))),
            failsWith(VerificationFailure.unsupportedAlgorithm));
      });
    }
    test('EC point not on the curve', () {
      final point = Uint8List(65)
        ..[0] = 4
        ..fillRange(1, 65, 1);
      expect(
          () => PublicKeyInfo.parse(DerObject.parse(
              spki(Oid.ecPublicKey, DerWriter.oid(Oid.p256), point))),
          failsWith(VerificationFailure.malformedEncoding));
    });
    test(
        'PSS salt too large for the key (parameters are not signed in a SignerInfo)',
        () {
      final tsa = pem('$fixtures/local/rsa_sha256/certs.pem').first;
      Uint8List explicit(int n, Uint8List inner) =>
          DerWriter.tlv(DerTag.contextConstructed(n), inner);
      final sha256 = DerWriter.sequence([DerWriter.oid(Oid.sha256)]);
      final params = DerWriter.sequence([
        explicit(0, sha256),
        explicit(1, DerWriter.sequence([DerWriter.oid(Oid.mgf1), sha256])),
        explicit(2, DerWriter.integer(BigInt.from(300))),
      ]);
      final sigAlg = DerObject.parse(
          DerWriter.sequence([DerWriter.oid(Oid.rsassaPss), params]));
      expect(
        () => verifySignature(
            sigAlg: sigAlg,
            data: Uint8List(1),
            signature: Uint8List(256),
            key: tsa.publicKey,
            what: 'test'),
        failsWith(VerificationFailure.unsupportedAlgorithm),
      );
    });
  });

  group('extra and decoy certificates', () {
    test('a token carrying an unsupported (Ed25519) certificate still verifies',
        () {
      expect(verifyCase(local('unsupported_extra')).chain, hasLength(3));
    });
    test(
        'decoys after the real chain (token certificates first) do not disturb it',
        () {
      final c = local('rsa_sha256');
      final extra = [
        ...pem('$fixtures/local/decoys/decoys.pem'),
        ...pem('$fixtures/local/chain_bomb/certs.pem'),
        ...pem('$fixtures/local/impostor_root/certs.pem'),
      ];
      expect(verifyCase(c, extra: extra).chain, hasLength(3));
    });
    test('the path search stops at its cap of signature checks', () {
      expect(
        () => verifyCase(local('no_certs'), extra: [
          pem('$fixtures/local/no_certs/certs.pem')
              .first, // the TSA certificate only, not its real issuer
          ...pem('$fixtures/local/decoys/decoys.pem'),
        ]),
        throwsA(isA<TimeStampVerificationException>()
            .having(
                (e) => e.reason, 'reason', VerificationFailure.untrustedChain)
            .having((e) => e.message, 'message', contains('gave up'))),
      );
    });
  });
}
