import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:chronoseal/src/der/der.dart';
import 'package:chronoseal/src/tsp/tst_info.dart';
import 'package:test/test.dart';

import 'evidence_record_test.dart' show bytesOf, dataDigest, ers, verifier;
import 'support.dart';

Uint8List tokenOf(Uint8List tsr) => TimeStampResponse.parse(tsr).token!.encoded;

Uint8List algId(HashAlgorithm h) => DerWriter.sequence([DerWriter.oid(h.oid)]);

Uint8List ats(Uint8List token,
        {HashAlgorithm? digestAlgorithm, List<List<Uint8List>>? tree}) =>
    DerWriter.sequence([
      if (digestAlgorithm != null)
        DerWriter.tlv(
            DerTag.contextConstructed(0), DerWriter.oid(digestAlgorithm.oid)),
      if (tree != null)
        DerWriter.tlv(DerTag.contextConstructed(2), [
          for (final list in tree)
            ...DerWriter.sequence(
                [for (final v in list) DerWriter.octetString(v)])
        ]),
      token,
    ]);

Uint8List record(List<List<Uint8List>> chains,
        {int version = 1,
        List<HashAlgorithm> algs = const [HashAlgorithm.sha256],
        List<Uint8List> optional = const []}) =>
    DerWriter.sequence([
      DerWriter.integer(BigInt.from(version)),
      DerWriter.sequence([for (final h in algs) algId(h)]),
      ...optional,
      DerWriter.sequence([for (final c in chains) DerWriter.sequence(c)]),
    ]);

void main() {
  final t1 = tokenOf(bytesOf('ts1.tsr'));
  final h1 = HashAlgorithm.sha256.hash(t1);
  final t2 = tokenOf(bytesOf('ts2.tsr'));
  void refuses(Uint8List der, VerificationFailure reason) => expect(
      () => verifier().verify(der, digest: dataDigest), failsWith(reason));

  test('the hand-built record matches the encoder', () {
    expect(
        record([
          [
            ats(t1),
            ats(t2, tree: [
              [h1]
            ])
          ]
        ]),
        bytesOf('chronoseal_2.ers'));
    // A renewal without reducedHashtree, the form RFC 4998 §5.2 allows and Bouncy Castle writes.
    expect(
        verifier()
            .verify(
                record([
                  [ats(t1), ats(t2)]
                ]),
                digest: dataDigest)
            .timeStamps,
        hasLength(2));
    // digestAlgorithm present and equal to the timestamp's.
    expect(
        verifier()
            .verify(
                record([
                  [ats(t1, digestAlgorithm: HashAlgorithm.sha256)]
                ]),
                digest: dataDigest)
            .timeStamps,
        hasLength(1));
  });

  group('E1 shape', () {
    test('version other than 1', () {
      refuses(
          record([
            [ats(t1)]
          ], version: 2),
          VerificationFailure.malformedEvidenceRecord);
    });
    test('empty sequence and empty chain', () {
      refuses(record([]), VerificationFailure.malformedEvidenceRecord);
      refuses(record([[]]), VerificationFailure.malformedEvidenceRecord);
    });
    test('empty digestAlgorithms', () {
      refuses(
          record([
            [ats(t1)]
          ], algs: []),
          VerificationFailure.malformedEvidenceRecord);
    });
    test('a hash value of the wrong length', () {
      refuses(
          record([
            [
              ats(t1),
              ats(t2, tree: [
                [h1.sublist(1)]
              ])
            ]
          ]),
          VerificationFailure.malformedEvidenceRecord);
    });
    test('an empty PartialHashtree', () {
      refuses(
          record([
            [
              ats(t1),
              ats(t2, tree: [[]])
            ]
          ]),
          VerificationFailure.malformedEvidenceRecord);
    });
    test('trailing bytes', () {
      refuses(Uint8List.fromList([...bytesOf('chronoseal_2.ers'), 0]),
          VerificationFailure.malformedEncoding);
    });
    test('two chains (hash-tree renewal)', () {
      refuses(
          record([
            [ats(t1)],
            [ats(t2)]
          ]),
          VerificationFailure.unsupportedEvidenceRecord);
    });
    test('cryptoInfos or encryptionInfo', () {
      final attr = DerWriter.sequence(
          [DerWriter.oid('1.2.3'), DerWriter.tlv(DerTag.set, [])]);
      refuses(
          record([
            [ats(t1)]
          ], optional: [
            DerWriter.tlv(DerTag.contextConstructed(0), attr)
          ]),
          VerificationFailure.unsupportedEvidenceRecord);
      refuses(
          record([
            [ats(t1)]
          ], optional: [
            DerWriter.tlv(DerTag.contextConstructed(1), attr)
          ]),
          VerificationFailure.unsupportedEvidenceRecord);
    });
    test('a list above the first with more than one value', () {
      refuses(
          record([
            [
              ats(t1),
              ats(t2, tree: [
                [h1],
                [h1, h1]
              ])
            ]
          ]),
          VerificationFailure.unsupportedEvidenceRecord);
    });
  });

  group('E2 hash algorithm', () {
    final t512 = local('rsa_sha512').bytes;
    test('digestAlgorithms does not list the chain algorithm', () {
      refuses(
          record([
            [ats(t1)]
          ], algs: [
            HashAlgorithm.sha512
          ]),
          VerificationFailure.evidenceHashAlgorithmMismatch);
    });
    test('digestAlgorithm differs from the timestamp', () {
      refuses(
          record([
            [ats(t1, digestAlgorithm: HashAlgorithm.sha512)]
          ]),
          VerificationFailure.evidenceHashAlgorithmMismatch);
    });
    test('the chain mixes algorithms', () {
      refuses(
          record([
            [ats(t1), ats(tokenOf(t512))]
          ]),
          VerificationFailure.evidenceHashAlgorithmMismatch);
    });
  });

  test('E4: a renewal list that leaves out the timestamp before', () {
    refuses(
        record([
          [
            ats(t1),
            ats(t2, tree: [
              [HashAlgorithm.sha256.hash(t2)]
            ])
          ]
        ]),
        VerificationFailure.evidenceChainBroken);
  });

  group('reduced hash trees in the first archive timestamp (E3)', () {
    final s1 = hexBytes(File('$ers/sibling1.txt').readAsStringSync());
    final s2 = hexBytes(File('$ers/sibling2.txt').readAsStringSync());
    final tree1 = tokenOf(bytesOf('tree1.tsr'));
    final tree2 = tokenOf(bytesOf('tree2.tsr'));
    test('one list with the digest and a sibling', () {
      expect(
          verifier()
              .verify(
                  record([
                    [
                      ats(tree1, tree: [
                        [s1, dataDigest]
                      ])
                    ]
                  ]),
                  digest: dataDigest)
              .timeStamps,
          hasLength(1));
    });
    test('two levels', () {
      expect(
          verifier()
              .verify(
                  record([
                    [
                      ats(tree2, tree: [
                        [dataDigest, s1],
                        [s2]
                      ])
                    ]
                  ]),
                  digest: dataDigest)
              .timeStamps,
          hasLength(1));
    });
    test('a first list without the digest', () {
      refuses(
          record([
            [
              ats(tree1, tree: [
                [s1, s2]
              ])
            ]
          ]),
          VerificationFailure.evidenceDataMismatch);
    });
    test('a tree that leads to another root', () {
      refuses(
          record([
            [
              ats(tree2, tree: [
                [dataDigest, s1]
              ])
            ]
          ]),
          VerificationFailure.evidenceDataMismatch);
      refuses(
          record([
            [
              ats(tree2, tree: [
                [dataDigest, s1],
                [s1]
              ])
            ]
          ]),
          VerificationFailure.evidenceDataMismatch);
    });
  });

  group('E5: a renewal in the same second as the timestamp it renews', () {
    test('renew refuses it', () {
      final r = EvidenceRecord.fromTimeStamp(bytesOf('same1.tsr'));
      expect(() => r.renew(bytesOf('same2.tsr')),
          failsWith(VerificationFailure.evidenceTimeOrder));
    });
    test('the verifier refuses it', () {
      final same1 = tokenOf(bytesOf('same1.tsr'));
      refuses(
          record([
            [
              ats(same1),
              ats(tokenOf(bytesOf('same2.tsr')), tree: [
                [HashAlgorithm.sha256.hash(same1)]
              ])
            ]
          ]),
          VerificationFailure.evidenceTimeOrder);
    });
  });

  test('mutated records only ever throw TimeStampVerificationException', () {
    final original = bytesOf('chronoseal_3.ers');
    final leaked = <String>[];
    var accepted = 0;
    for (var i = 0; i < original.length; i += 5) {
      for (final mask in [0x01, 0xff]) {
        final b = Uint8List.fromList(original)..[i] ^= mask;
        try {
          verifier().verify(b, digest: dataDigest);
          accepted++;
        } on TimeStampVerificationException {
          // expected
        } catch (e) {
          leaked.add(
              'byte $i ^ 0x${mask.toRadixString(16)}: ${e.runtimeType}: $e');
        }
      }
    }
    expect(leaked, isEmpty);
    // Every timestamp but the newest is hashed whole into the next one, so only the newest token's unsigned
    // bookkeeping can change without failing.
    expect(accepted, lessThan(original.length ~/ 50),
        reason: '$accepted mutations accepted');
  });
}
