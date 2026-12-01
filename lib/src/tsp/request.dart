import 'dart:math';
import 'dart:typed_data';

import '../algorithms.dart';
import '../der/der.dart';

/// An RFC 3161 TimeStampReq for a digest the caller already computed.
final class TimeStampRequest {
  TimeStampRequest({
    required Uint8List digest,
    this.hashAlgorithm = HashAlgorithm.sha256,
    this.nonce,
    this.certReq = true,
    this.policy,
  }) : digest = Uint8List.fromList(digest) {
    if (digest.length != hashAlgorithm.length) {
      throw ArgumentError.value(digest.length, 'digest',
          'expected ${hashAlgorithm.length} bytes for $hashAlgorithm');
    }
    if (nonce != null && nonce!.isNegative) {
      throw ArgumentError.value(nonce, 'nonce', 'must not be negative');
    }
  }

  /// A random 64-bit nonce from a cryptographically secure source.
  static BigInt randomNonce() {
    final r = Random.secure();
    var v = BigInt.zero;
    for (var i = 0; i < 8; i++) {
      v = (v << 8) | BigInt.from(r.nextInt(256));
    }
    return v;
  }

  final Uint8List digest;
  final HashAlgorithm hashAlgorithm;
  final BigInt? nonce;

  /// Ask the TSA to include its certificate in the token. Leave it true unless the caller supplies the certificate
  /// to the verifier.
  final bool certReq;

  /// Optional TSA policy OID.
  final String? policy;

  /// The DER encoding, ready to POST as `application/timestamp-query`.
  Uint8List encode() => DerWriter.sequence([
        DerWriter.integer(BigInt.one),
        DerWriter.sequence([
          DerWriter.sequence([DerWriter.oid(hashAlgorithm.oid)]),
          DerWriter.octetString(digest),
        ]),
        if (policy != null) DerWriter.oid(policy!),
        if (nonce != null) DerWriter.integer(nonce!),
        if (certReq) DerWriter.boolean(true), // DEFAULT FALSE is omitted in DER
      ]);
}
