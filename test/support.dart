import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:test/test.dart';

const fixtures = 'test/fixtures';

Uint8List hexBytes(String hex) {
  final h = hex.trim();
  return Uint8List.fromList([
    for (var i = 0; i < h.length; i += 2)
      int.parse(h.substring(i, i + 2), radix: 16)
  ]);
}

/// One fixture case: the response (`tsr`) or bare token (`token`), its digest, hash and nonce.
final class Case {
  Case(this.dir);

  final String dir;

  String _read(String f) => File('$dir/$f').readAsStringSync().trim();
  bool has(String f) => File('$dir/$f').existsSync();

  Uint8List get digest => hexBytes(_read('digest.txt'));
  HashAlgorithm get hash => HashAlgorithm.values.byName(_read('hash.txt'));
  BigInt? get nonce =>
      has('nonce.txt') ? BigInt.parse(_read('nonce.txt'), radix: 16) : null;
  bool get isToken => has('token');
  Uint8List get bytes =>
      File('$dir/${isToken ? 'token' : 'tsr'}').readAsBytesSync();
}

Case local(String name) => Case('$fixtures/local/$name');

List<X509Certificate> pem(String path) =>
    X509Certificate.parsePem(File(path).readAsStringSync());

TimeStampVerifier localVerifier() =>
    TimeStampVerifier(trustedRoots: pem('$fixtures/local/roots.pem'));

/// Verifies [c] as a response or token, with its own digest and nonce unless overridden.
VerifiedTimeStamp verifyCase(
  Case c, {
  TimeStampVerifier? verifier,
  Uint8List? bytes,
  Uint8List? digest,
  HashAlgorithm? hash,
  BigInt? nonce,
  bool useNonce = true,
  List<X509Certificate> extra = const [],
}) {
  final v = verifier ?? localVerifier();
  final b = bytes ?? c.bytes;
  final n = useNonce ? (nonce ?? c.nonce) : null;
  return c.isToken
      ? v.verifyToken(b,
          digest: digest ?? c.digest,
          hashAlgorithm: hash ?? c.hash,
          nonce: n,
          extraCertificates: extra)
      : v.verifyResponse(b,
          digest: digest ?? c.digest,
          hashAlgorithm: hash ?? c.hash,
          nonce: n,
          extraCertificates: extra);
}

Matcher failsWith(VerificationFailure reason) => throwsA(
      isA<TimeStampVerificationException>()
          .having((e) => e.reason, 'reason', reason),
    );

/// Index of [needle] in [hay], or -1.
int indexOf(List<int> hay, List<int> needle, [int from = 0]) {
  outer:
  for (var i = from; i <= hay.length - needle.length; i++) {
    for (var j = 0; j < needle.length; j++) {
      if (hay[i + j] != needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}
