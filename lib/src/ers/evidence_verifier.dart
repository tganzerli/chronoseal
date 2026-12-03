import 'dart:typed_data';

import '../errors.dart';
import '../verifier.dart';
import '../x509/certificate.dart';
import 'evidence_record.dart';
import 'hash_tree.dart';

/// An evidence record that passed every verification rule.
final class VerifiedEvidence {
  VerifiedEvidence._(this.timeStamps);

  /// The verified timestamps, oldest first.
  final List<VerifiedTimeStamp> timeStamps;

  /// What the record proves: the data digest existed at this time (the genTime of the first timestamp).
  DateTime get provenAt => timeStamps.first.genTime;

  /// The earliest certificate expiry in the newest timestamp's path: renew the record before it.
  DateTime get renewBefore => timeStamps.last.chainNotAfter;
}

/// Verifies RFC 4998 evidence records offline, against trust anchors chosen by the caller.
///
/// Each timestamp passes every [TimeStampVerifier] rule, with its certification path valid at its own genTime and
/// at the genTime of the next timestamp; the newest one's path is also checked at the time the caller passes, if
/// any. Revocation is not checked.
final class EvidenceRecordVerifier {
  EvidenceRecordVerifier({required List<X509Certificate> trustedRoots})
      : _timeStamps = TimeStampVerifier(trustedRoots: trustedRoots);

  final TimeStampVerifier _timeStamps;

  /// Verifies [evidenceDer] as evidence that [digest] (computed with the record's hash algorithm) existed at
  /// [VerifiedEvidence.provenAt]. [at], when given, is a time at which the newest timestamp must still verify,
  /// typically now. Without [at], no time after the newest genTime is checked: a record whose newest certificates
  /// have since expired is accepted, and [VerifiedEvidence.renewBefore] is then in the past.
  VerifiedEvidence verify(Uint8List evidenceDer,
      {required Uint8List digest, DateTime? at}) {
    final record = EvidenceRecord.parse(evidenceDer); // E1, E2
    final chain = record.archiveTimeStamps;
    final h = record.hashAlgorithm;

    // E5: strictly increasing genTime.
    for (var i = 1; i < chain.length; i++) {
      if (!chain[i].tstInfo.genTime.isAfter(chain[i - 1].tstInfo.genTime)) {
        throw TimeStampVerificationException(
            VerificationFailure.evidenceTimeOrder,
            'timestamp ${i + 1} is not newer than timestamp $i');
      }
    }

    final verified = <VerifiedTimeStamp>[];
    for (var i = 0; i < chain.length; i++) {
      final ats = chain[i];
      // E3, E4: the first covers the data digest, each later one the timestamp before it.
      final leaf = i == 0 ? digest : h.hash(chain[i - 1].timeStamp.encoded);
      final root = reducedTreeRoot(h, leaf, ats.reducedHashtree);
      if (root == null || !bytesEqual(root, ats.tstInfo.hashedMessage)) {
        throw i == 0
            ? TimeStampVerificationException(
                VerificationFailure.evidenceDataMismatch,
                'the first timestamp does not cover the expected ${h.name} digest')
            : TimeStampVerificationException(
                VerificationFailure.evidenceChainBroken,
                'timestamp ${i + 1} does not cover timestamp $i');
      }
      // E6: every R1–R15 rule, the path also valid when the next timestamp was made.
      final alsoAt = i < chain.length - 1
          ? [chain[i + 1].tstInfo.genTime]
          : [if (at != null) at];
      verified.add(verifyTokenAlsoAt(_timeStamps, ats.timeStamp,
          digest: root, hashAlgorithm: h, chainAlsoAt: alsoAt));
    }
    return VerifiedEvidence._(List.unmodifiable(verified));
  }
}
