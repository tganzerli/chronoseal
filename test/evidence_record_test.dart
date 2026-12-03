import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:chronoseal/src/tsp/tst_info.dart';
import 'package:test/test.dart';

import 'support.dart';

const ers = '$fixtures/ers';
Uint8List bytesOf(String name) => File('$ers/$name').readAsBytesSync();
Uint8List get dataDigest =>
    hexBytes(File('$ers/digest.txt').readAsStringSync());
EvidenceRecordVerifier verifier() =>
    EvidenceRecordVerifier(trustedRoots: pem('$ers/roots.pem'));

void main() {
  group('EvidenceRecord', () {
    test('fromTimeStamp reads a TimeStampResp or a bare token alike', () {
      final fromTsr = EvidenceRecord.fromTimeStamp(bytesOf('ts1.tsr'));
      final token = TimeStampResponse.parse(bytesOf('ts1.tsr')).token!.encoded;
      final fromToken = EvidenceRecord.fromTimeStamp(token);
      expect(fromToken.encode(), fromTsr.encode());
      expect(fromTsr.timeStamps, [token]);
      expect(fromTsr.hashAlgorithm, HashAlgorithm.sha256);
    });

    test('renewalDigest is what Bouncy Castle asks the TSA to stamp', () {
      final r1 = EvidenceRecord.fromTimeStamp(bytesOf('ts1.tsr'));
      expect(r1.renewalDigest(),
          hexBytes(File('$ers/renewal2.txt').readAsStringSync()));
      final r2 = r1.renew(bytesOf('ts2.tsr'));
      expect(r2.renewalDigest(),
          hexBytes(File('$ers/renewal3.txt').readAsStringSync()));
    });

    test('encoding is deterministic and survives a round trip', () {
      final r3 = EvidenceRecord.fromTimeStamp(bytesOf('ts1.tsr'))
          .renew(bytesOf('ts2.tsr'))
          .renew(bytesOf('ts3.tsr'));
      expect(r3.encode(), bytesOf('chronoseal_3.ers'));
      expect(EvidenceRecord.parse(r3.encode()).encode(), r3.encode());
      expect(r3.timeStamps, hasLength(3));
    });

    test('a record Bouncy Castle renewed can be renewed here, and back', () {
      final bc2 = EvidenceRecord.parse(bytesOf('bc_2.ers'));
      expect(bc2.renewalDigest(),
          hexBytes(File('$ers/renewal3.txt').readAsStringSync()));
      expect(bc2.renew(bytesOf('ts3.tsr')).timeStamps, hasLength(3));
    });

    test('renew refuses a timestamp that does not cover renewalDigest', () {
      final r1 = EvidenceRecord.fromTimeStamp(bytesOf('ts1.tsr'));
      expect(() => r1.renew(bytesOf('ts3.tsr')),
          failsWith(VerificationFailure.evidenceChainBroken));
      expect(() => r1.renew(bytesOf('ts1.tsr')),
          failsWith(VerificationFailure.evidenceChainBroken));
    });

    test('renew refuses a timestamp with another hash algorithm', () {
      final r1 = EvidenceRecord.fromTimeStamp(bytesOf('ts1.tsr'));
      expect(() => r1.renew(local('rsa_sha512').bytes),
          failsWith(VerificationFailure.evidenceHashAlgorithmMismatch));
    });
  });

  group('EvidenceRecordVerifier accepts', () {
    for (final (name, n) in [
      ('chronoseal_1.ers', 1),
      ('chronoseal_2.ers', 2),
      ('chronoseal_3.ers', 3),
      ('bc_2.ers', 2),
      ('bc_3.ers', 3),
      ('skip_middle.ers', 2),
    ]) {
      test(name, () {
        final v = verifier().verify(bytesOf(name), digest: dataDigest);
        expect(v.timeStamps, hasLength(n));
        final first = TimeStampVerifier(trustedRoots: pem('$ers/roots.pem'))
            .verifyResponse(bytesOf('ts1.tsr'), digest: dataDigest);
        expect(v.provenAt, first.genTime);
        expect(v.renewBefore, v.timeStamps.last.chainNotAfter);
      });
    }

    test('a renewed record after the first certificate expired', () {
      final later = DateTime.utc(2030);
      final v = verifier()
          .verify(bytesOf('chronoseal_2.ers'), digest: dataDigest, at: later);
      expect(v.timeStamps.first.chainNotAfter.isBefore(later), isTrue);
      expect(v.renewBefore, DateTime.utc(2045));
    });
  });

  group('EvidenceRecordVerifier refuses', () {
    test('an unrenewed record once its certificate expired (E6)', () {
      expect(
          () => verifier().verify(bytesOf('chronoseal_1.ers'),
              digest: dataDigest, at: DateTime.utc(2030)),
          failsWith(VerificationFailure.certificateNotValidAtTime));
    });

    test('a renewal made after the certificate expired (E6)', () {
      expect(() => verifier().verify(bytesOf('late.ers'), digest: dataDigest),
          failsWith(VerificationFailure.certificateNotValidAtTime));
    });

    test('another data digest (E3)', () {
      final other = Uint8List.fromList(dataDigest)..[0] ^= 1;
      for (final name in ['chronoseal_1.ers', 'chronoseal_3.ers', 'bc_3.ers']) {
        expect(() => verifier().verify(bytesOf(name), digest: other),
            failsWith(VerificationFailure.evidenceDataMismatch));
      }
    });

    test('a link that does not cover the timestamp before (E4)', () {
      expect(
          () =>
              verifier().verify(bytesOf('broken_link.ers'), digest: dataDigest),
          failsWith(VerificationFailure.evidenceChainBroken));
    });

    test('timestamps out of order (E5)', () {
      expect(
          () => verifier()
              .verify(bytesOf('swapped_order.ers'), digest: dataDigest),
          failsWith(VerificationFailure.evidenceTimeOrder));
    });

    test('roots that do not anchor the timestamps', () {
      expect(
          () => EvidenceRecordVerifier(
                  trustedRoots: pem('$fixtures/real/digicert/root.pem'))
              .verify(bytesOf('chronoseal_3.ers'), digest: dataDigest),
          failsWith(VerificationFailure.untrustedChain));
    });
  });

  test('a real DigiCert timestamp renewed by GlobalSign', () {
    final digicert = Case('$fixtures/real/digicert');
    final renewed = EvidenceRecord.fromTimeStamp(digicert.bytes)
        .renew(File('$fixtures/real/renewal/globalsign.tsr').readAsBytesSync());
    final v = EvidenceRecordVerifier(trustedRoots: [
      ...pem('$fixtures/real/digicert/root.pem'),
      ...pem('$fixtures/real/globalsign/root.pem'),
    ]).verify(renewed.encode(), digest: digicert.digest);
    expect(v.timeStamps, hasLength(2));
    expect(v.timeStamps.last.chain, hasLength(4));
    expect(v.provenAt.isBefore(v.timeStamps.last.genTime), isTrue);
  });

  test(
      'the Bouncy Castle verdicts recorded in bc.txt (tool/crosscheck_bc/run.sh) are the expected ones',
      () {
    final lines = File('$ers/bc.txt').readAsLinesSync().skip(1);
    for (final l in lines) {
      final ok = !l.contains('other-digest') &&
          !l.startsWith('broken_link') &&
          !l.startsWith('swapped_order');
      expect(l.endsWith(ok ? ': OK' : ': FAIL'), isTrue, reason: l);
    }
  });
}
