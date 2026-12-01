import 'package:chronoseal/chronoseal.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  group('accepts', () {
    for (final name in [
      'rsa_sha256',
      'rsa_sha512',
      'rsa_ess_v1',
      'ecdsa_p384',
      'rsa_pss_chain',
      'cms_control'
    ]) {
      test(name, () {
        final c = local(name);
        final ts = verifyCase(c);
        expect(ts.chain, hasLength(3), reason: 'TSA, intermediate, root');
        expect(ts.policy, '1.3.6.1.4.1.55555.2.1');
        expect(ts.genTime.isUtc, isTrue);
        expect(ts.chainNotAfter.isAfter(ts.genTime), isTrue);
      });
    }

    test('without the nonce (a stored .tsr is verified later)', () {
      expect(verifyCase(local('rsa_sha256'), useNonce: false).serialNumber,
          isNotNull);
    });

    test('accuracy is read', () {
      expect(
        verifyCase(local('rsa_sha256')).accuracy,
        const Duration(seconds: 1, milliseconds: 500, microseconds: 100),
      );
    });

    test('extra certificates alongside those in the token are harmless', () {
      // The token-without-certificates case is R10 in rules_test.dart.
      final c = local('rsa_sha256');
      expect(() => verifyCase(c, extra: pem('${c.dir}/certs.pem')),
          returnsNormally);
    });
  });

  group('rejects certificate problems', () {
    final cases = {
      'eku_noncritical': VerificationFailure.extendedKeyUsageInvalid, // R11
      'eku_extra': VerificationFailure.extendedKeyUsageInvalid, // R11
      'unknown_critical': VerificationFailure.unknownCriticalExtension, // R15
      'expired': VerificationFailure.certificateNotValidAtTime, // R14
      'not_yet_valid': VerificationFailure.certificateNotValidAtTime, // R14
      'issuer_not_ca': VerificationFailure.invalidIssuer, // R13
      'issuer_no_certsign': VerificationFailure.invalidIssuer, // R13
      'pathlen_exceeded': VerificationFailure.invalidIssuer, // R13
      'untrusted_root': VerificationFailure.untrustedChain, // R12
    };
    cases.forEach((name, reason) {
      test('$name → ${reason.name}',
          () => expect(() => verifyCase(local(name)), failsWith(reason)));
    });
  });
}
