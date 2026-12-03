import 'dart:typed_data';

import '../algorithms.dart';
import '../x509/certificate.dart' show bytesEqual;

/// Bytewise ascending order of hash values ("binary ascending order", RFC 4998 §4.2).
int compareHashes(Uint8List a, Uint8List b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    final d = a[i] - b[i];
    if (d != 0) return d;
  }
  return a.length - b.length;
}

/// The node above a group of hash values: the value itself for a group of one, otherwise the hash of the values
/// sorted in binary ascending order and concatenated (RFC 4998 §4.2 steps 3 and 4).
Uint8List groupHash(HashAlgorithm h, List<Uint8List> group) {
  if (group.length == 1) return group.single;
  final sorted = [...group]..sort(compareHashes);
  return h.hash([for (final v in sorted) ...v]);
}

/// The root hash a reduced hash tree leads to from [leaf] (RFC 4998 §4.3 steps 2 and 3), or null when [leaf] is not
/// in the first list.
///
/// The first list holds [leaf] and its siblings; each later list holds the one sibling of the node computed from
/// the list below it (the parser rejects later lists with more). With no tree, the root is [leaf] itself (an archive timestamp that
/// simply stamps one value, §3.2).
Uint8List? reducedTreeRoot(
    HashAlgorithm h, Uint8List leaf, List<List<Uint8List>>? tree) {
  if (tree == null) return leaf;
  if (!tree.first.any((v) => bytesEqual(v, leaf))) return null;
  var node = groupHash(h, tree.first);
  for (final siblings in tree.skip(1)) {
    node = groupHash(h, [...siblings, node]);
  }
  return node;
}
