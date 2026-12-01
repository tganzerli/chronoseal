// Requests a timestamp for a file and verifies it.
//
//   dart run example/chronoseal_example.dart <file> <tsa-url> <root.pem>
//
// Example: dart run example/chronoseal_example.dart README.md http://timestamp.digicert.com digicert-g4.pem
import 'dart:io';

import 'package:chronoseal/io.dart';

Future<void> main(List<String> args) async {
  if (args.length != 3) {
    stderr.writeln('usage: chronoseal_example <file> <tsa-url> <root.pem>');
    exitCode = 64;
    return;
  }
  final digest = HashAlgorithm.sha256.hash(File(args[0]).readAsBytesSync());
  final request =
      TimeStampRequest(digest: digest, nonce: TimeStampRequest.randomNonce());
  final tsr = await TsaClient(Uri.parse(args[1])).request(request);

  final verifier = TimeStampVerifier(
      trustedRoots: X509Certificate.parsePem(File(args[2]).readAsStringSync()));
  try {
    final ts =
        verifier.verifyResponse(tsr, digest: digest, nonce: request.nonce);
    File('${args[0]}.tsr').writeAsBytesSync(tsr);
    stdout.writeln(
        'stamped at ${ts.genTime} (policy ${ts.policy}, serial ${ts.serialNumber}); '
        'chain valid until ${ts.chainNotAfter}; saved ${args[0]}.tsr');
  } on TimeStampVerificationException catch (e) {
    stderr.writeln('rejected: ${e.reason.name}: ${e.message}');
    exitCode = 1;
  }
}
