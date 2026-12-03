import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../algorithms.dart';
import '../cms/signed_data.dart';
import '../der/der.dart';
import '../errors.dart';
import '../oids.dart';
import '../tsp/tst_info.dart';
import '../x509/certificate.dart' show bytesEqual;
import 'hash_tree.dart';

Never _shape(String message) => throw TimeStampVerificationException(
    VerificationFailure.malformedEvidenceRecord, message);

Never _unsupported(String message) => throw TimeStampVerificationException(
    VerificationFailure.unsupportedEvidenceRecord, message);

/// The timestamp token in a TimeStampResp, or [bytes] itself when it already is a token (a ContentInfo).
DerObject _tokenOf(Uint8List bytes) {
  final top = DerObject.parse(bytes);
  final c = top.expect(DerTag.sequence).children;
  if (c.isNotEmpty && c.first.tag == DerTag.oid) return top;
  final resp = TimeStampResponse.parse(bytes);
  final s = resp.status.status;
  if (s != PkiStatus.granted && s != PkiStatus.grantedWithMods) {
    throw TimeStampVerificationException(
        VerificationFailure.notGranted, 'TSA answered ${s.name}');
  }
  final token = resp.token;
  if (token == null) {
    throw TimeStampVerificationException(VerificationFailure.unexpectedContent,
        'granted response without a token');
  }
  return token;
}

/// The TSTInfo of a token, read but not verified.
TstInfo _tstInfoOf(DerObject token) {
  final sd = SignedData.fromContentInfo(token);
  if (sd.eContentType != Oid.tstInfo) {
    throw TimeStampVerificationException(VerificationFailure.unexpectedContent,
        'eContentType is ${sd.eContentType}');
  }
  return TstInfo.parse(sd.eContent);
}

/// One ArchiveTimeStamp (RFC 4998 §4.1), kept over its original bytes. Package-internal.
@internal
final class ArchiveTimeStamp {
  ArchiveTimeStamp._(this.encoded, this.digestAlgorithm, this.attributes,
      this.reducedHashtree, this.timeStamp, this.tstInfo);

  factory ArchiveTimeStamp.parse(DerObject obj) {
    final c = obj.expect(DerTag.sequence).children;
    var i = 0;
    HashAlgorithm? alg;
    DerObject? attributes;
    List<List<Uint8List>>? tree;
    if (i < c.length && c[i].tag == DerTag.contextConstructed(0)) {
      // [0] IMPLICIT AlgorithmIdentifier: the SEQUENCE contents under the context tag.
      alg = readHashAlgorithm(
          DerObject.parse(DerWriter.tlv(DerTag.sequence, c[i++].content)));
    }
    if (i < c.length && c[i].tag == DerTag.contextConstructed(1)) {
      attributes = c[i++];
      if (attributes.children.isEmpty) _shape('empty attributes');
    }
    if (i < c.length && c[i].tag == DerTag.contextConstructed(2)) {
      tree = [
        for (final pht in c[i++].children)
          [
            for (final v in pht.expect(DerTag.sequence).children)
              v.expect(DerTag.octetString).content
          ]
      ];
      if (tree.isEmpty || tree.any((list) => list.isEmpty)) {
        _shape('empty reducedHashtree or PartialHashtree');
      }
      // Above the first list, readings of §4.2 differ when a list holds more than one sibling (one group with the
      // node, or a subtree paired with it); with one sibling they agree.
      if (tree.skip(1).any((list) => list.length > 1)) {
        _unsupported(
            'a reducedHashtree list above the first with more than one value is ambiguous in RFC 4998');
      }
    }
    if (i != c.length - 1) _shape('unexpected fields in ArchiveTimeStamp');
    final timeStamp = c[i];
    final tst = _tstInfoOf(timeStamp);
    final h = alg ?? tst.hashAlgorithm;
    if (tree != null && tree.any((l) => l.any((v) => v.length != h.length))) {
      _shape('a hash value in the reducedHashtree is not a ${h.name} digest');
    }
    return ArchiveTimeStamp._(
        obj.encoded,
        alg,
        attributes,
        tree == null
            ? null
            : List.unmodifiable(tree.map(List<Uint8List>.unmodifiable)),
        timeStamp,
        tst);
  }

  final Uint8List encoded;
  final HashAlgorithm? digestAlgorithm;
  final DerObject? attributes;
  final List<List<Uint8List>>? reducedHashtree;

  /// The ContentInfo of the timestamp token.
  final DerObject timeStamp;

  /// Read from [timeStamp] without verifying it.
  final TstInfo tstInfo;

  /// The hash algorithm of this archive timestamp: [digestAlgorithm], or the timestamp's when absent (§4.1).
  HashAlgorithm get hashAlgorithm => digestAlgorithm ?? tstInfo.hashAlgorithm;
}

/// An RFC 4998 evidence record for one data object, with one ArchiveTimeStampChain: the first timestamp over the
/// data digest, and each later one over the timestamp before it (timestamp renewal, §5.2).
///
/// Building and renewing a record needs no trust anchors; [EvidenceRecordVerifier] checks it. Hash-tree renewal
/// (a second chain, needed when the hash algorithm weakens) is not supported.
final class EvidenceRecord {
  EvidenceRecord._(this._digestAlgorithms, this._chain);

  /// A record whose first archive timestamp is an existing timestamp: a TimeStampResp (the `.tsr` a TSA returns) or
  /// a bare token. Nothing is stamped again: the digest the timestamp covers is the data digest of the record.
  factory EvidenceRecord.fromTimeStamp(Uint8List tsrOrToken) {
    final token = _tokenOf(tsrOrToken);
    final ats = ArchiveTimeStamp.parse(
        DerObject.parse(DerWriter.sequence([token.encoded])));
    return EvidenceRecord._(
        DerWriter.sequence([
          DerWriter.sequence([DerWriter.oid(ats.hashAlgorithm.oid)])
        ]),
        [ats]);
  }

  /// Reads a DER EvidenceRecord. Rejects the shapes [EvidenceRecordVerifier] does not support (other versions, more
  /// than one chain, cryptoInfos, encryptionInfo, ambiguous hash trees) and mixed hash algorithms; it does not check
  /// the links, the time order or any signature, so verify a record before renewing it.
  factory EvidenceRecord.parse(Uint8List der) {
    final c = DerObject.parse(der).expect(DerTag.sequence).children;
    if (c.length < 3) _shape('EvidenceRecord too short');
    if (c[0].integer != BigInt.one) _shape('version must be 1');
    final algs = c[1].expect(DerTag.sequence);
    final listed = [for (final a in algs.children) readHashAlgorithm(a)];
    if (listed.isEmpty) _shape('empty digestAlgorithms');
    var i = 2;
    if (c[i].tag == DerTag.contextConstructed(0)) {
      _unsupported('cryptoInfos are not supported');
    }
    if (c[i].tag == DerTag.contextConstructed(1)) {
      _unsupported('encryptionInfo is not supported');
    }
    if (i != c.length - 1) _shape('unexpected fields in EvidenceRecord');
    final sequence = c[i].expect(DerTag.sequence).children;
    if (sequence.isEmpty) _shape('empty ArchiveTimeStampSequence');
    if (sequence.length > 1) {
      _unsupported(
          'more than one ArchiveTimeStampChain (hash-tree renewal) is not supported');
    }
    final chain = [
      for (final a in sequence.single.expect(DerTag.sequence).children)
        ArchiveTimeStamp.parse(a)
    ];
    if (chain.isEmpty) _shape('empty ArchiveTimeStampChain');

    // E2: one hash algorithm for the whole chain, matching each timestamp and listed in digestAlgorithms.
    final h = chain.first.hashAlgorithm;
    for (final ats in chain) {
      final d = ats.digestAlgorithm;
      if (d != null && d != ats.tstInfo.hashAlgorithm) {
        _mismatch(
            'archive timestamp digestAlgorithm ${d.name} differs from its timestamp\'s ${ats.tstInfo.hashAlgorithm.name}');
      }
      if (ats.hashAlgorithm != h) {
        _mismatch('the chain mixes ${h.name} and ${ats.hashAlgorithm.name}');
      }
    }
    if (!listed.contains(h)) {
      _mismatch('digestAlgorithms does not list ${h.name}');
    }
    return EvidenceRecord._(algs.encoded, List.unmodifiable(chain));
  }

  final Uint8List _digestAlgorithms;
  final List<ArchiveTimeStamp> _chain;

  /// The hash algorithm of the chain, the one the first timestamp used for the data digest.
  HashAlgorithm get hashAlgorithm => _chain.first.hashAlgorithm;

  /// The timestamp tokens (DER ContentInfo), oldest first.
  List<Uint8List> get timeStamps =>
      List.unmodifiable([for (final a in _chain) a.timeStamp.encoded]);

  /// Package-internal: the archive timestamps, oldest first.
  @internal
  List<ArchiveTimeStamp> get archiveTimeStamps => _chain;

  /// The hashes of every timestamp in the chain (DER ContentInfo), sorted in binary ascending order.
  List<Uint8List> _timeStampHashes() => [
        for (final a in _chain) hashAlgorithm.hash(a.timeStamp.encoded)
      ]..sort(compareHashes);

  /// The digest the next timestamp must cover (RFC 4998 §5.2): the hash, with [hashAlgorithm], of the DER
  /// ContentInfo of the timestamp when the chain has one; with more, the hash of all their hashes sorted in binary
  /// ascending order and concatenated, so the new timestamp covers every earlier one. Request it with
  /// `TimeStampRequest(digest: renewalDigest(), hashAlgorithm: hashAlgorithm)`.
  Uint8List renewalDigest() => groupHash(hashAlgorithm, _timeStampHashes());

  /// A new record with [tsrOrToken] (a TimeStampResp or a bare token) appended as the next archive timestamp.
  ///
  /// Checks that it covers [renewalDigest] with [hashAlgorithm] and is newer than the last one; its signature and
  /// certificates are checked only by [EvidenceRecordVerifier]. The new archive timestamp carries the hashes of the
  /// earlier timestamps as the first (and only) list of its reducedHashtree.
  EvidenceRecord renew(Uint8List tsrOrToken) {
    final token = _tokenOf(tsrOrToken);
    final tst = _tstInfoOf(token);
    final digest = renewalDigest();
    if (tst.hashAlgorithm != hashAlgorithm) {
      _mismatch(
          'the renewal timestamp uses ${tst.hashAlgorithm.name}, the chain ${hashAlgorithm.name}');
    }
    if (!bytesEqual(tst.hashedMessage, digest)) {
      throw TimeStampVerificationException(
          VerificationFailure.evidenceChainBroken,
          'the renewal timestamp does not cover renewalDigest()');
    }
    if (!tst.genTime.isAfter(_chain.last.tstInfo.genTime)) {
      throw TimeStampVerificationException(
          VerificationFailure.evidenceTimeOrder,
          'the renewal timestamp is not newer than the last one');
    }
    final ats = DerWriter.sequence([
      DerWriter.tlv(
          DerTag.contextConstructed(2),
          DerWriter.sequence(
              [for (final v in _timeStampHashes()) DerWriter.octetString(v)])),
      token.encoded,
    ]);
    return EvidenceRecord._(
        _digestAlgorithms,
        List.unmodifiable(
            [..._chain, ArchiveTimeStamp.parse(DerObject.parse(ats))]));
  }

  /// The DER EvidenceRecord.
  Uint8List encode() => DerWriter.sequence([
        DerWriter.integer(BigInt.one),
        _digestAlgorithms,
        DerWriter.sequence([
          DerWriter.sequence([for (final a in _chain) a.encoded])
        ]),
      ]);
}

Never _mismatch(String message) => throw TimeStampVerificationException(
    VerificationFailure.evidenceHashAlgorithmMismatch, message);
