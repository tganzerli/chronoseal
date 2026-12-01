import 'package:chronoseal/chronoseal.dart';
import 'package:test/test.dart';

import 'support.dart';

/// Responses recorded from public TSAs by tool/fetch_real_fixtures.sh, verified offline against the pinned roots.
void main() {
  const expected = {
    // name: (chain length, policy)
    'digicert': (3, '2.16.840.1.114412.7.1'),
    'globalsign': (4, '1.3.6.1.4.1.4146.2.3.2.2'),
    // ESS v1 (SHA-1) listing the signer first and then the path; the signer is cross-certified to USERTrust.
    'sectigo': (4, '1.3.6.1.4.1.6449.2.1.1'),
  };

  TimeStampVerifier verifierFor(String name) =>
      TimeStampVerifier(trustedRoots: pem('$fixtures/real/$name/root.pem'));

  expected.forEach((name, e) {
    test('$name verifies against its pinned root', () {
      final c = Case('$fixtures/real/$name');
      final ts = verifyCase(c, verifier: verifierFor(name));
      expect(ts.chain, hasLength(e.$1));
      expect(ts.policy, e.$2);
      expect(ts.chainNotAfter.isAfter(ts.genTime), isTrue);
      expect(ts.chain.last, verifierFor(name).trustedRoots.single,
          reason: 'ends at the caller root, not a token one');
    });
  });

  test('a receipt does not verify against another authority root', () {
    final c = Case('$fixtures/real/digicert');
    expect(() => verifyCase(c, verifier: verifierFor('globalsign')),
        failsWith(VerificationFailure.untrustedChain));
  });

  test(
      'both pinned roots together accept both authorities (a two-authority configuration)',
      () {
    final v = TimeStampVerifier(trustedRoots: [
      ...pem('$fixtures/real/digicert/root.pem'),
      ...pem('$fixtures/real/globalsign/root.pem'),
    ]);
    for (final n in ['digicert', 'globalsign']) {
      expect(() => verifyCase(Case('$fixtures/real/$n'), verifier: v),
          returnsNormally,
          reason: n);
    }
  });
}
