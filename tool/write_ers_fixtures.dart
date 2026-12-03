// Writes chronoseal's evidence records into test/fixtures/ers from the timestamps tool/make_ers_fixtures.sh made.
// Run by that script; the test suite only reads the output.
import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/chronoseal.dart';
import 'package:chronoseal/src/der/der.dart';

void main(List<String> args) {
  final dir = args.single;
  Uint8List read(String name) => File('$dir/$name').readAsBytesSync();
  void write(String name, Uint8List bytes) =>
      File('$dir/$name').writeAsBytesSync(bytes);

  final r1 = EvidenceRecord.fromTimeStamp(read('ts1.tsr'));
  final r2 = r1.renew(read('ts2.tsr'));
  final r3 = r2.renew(read('ts3.tsr'));
  write('chronoseal_1.ers', r1.encode());
  write('chronoseal_2.ers', r2.encode());
  write('chronoseal_3.ers', r3.encode());

  // The third archive timestamp right after the first: still evidence, since it covers timestamps 1 and 2.
  final ats = _archiveTimeStamps(r3.encode());
  write('skip_middle.ers', _record([ats[0], ats[2]]));
  // A renewal of another timestamp after the first: it does not cover it.
  final other = _archiveTimeStamps(
      EvidenceRecord.fromTimeStamp(read('late1.tsr'))
          .renew(read('late2.tsr'))
          .encode());
  write('broken_link.ers', _record([ats[0], other[1]]));
  // A late renewal: made after the first timestamp's certificate expired.
  write(
      'late.ers',
      EvidenceRecord.fromTimeStamp(read('late1.tsr'))
          .renew(read('late2.tsr'))
          .encode());
  // The first two archive timestamps in reverse order.
  write('swapped_order.ers', _record([ats[1], ats[0]]));
}

List<Uint8List> _archiveTimeStamps(Uint8List ers) => [
      for (final a in DerObject.parse(ers).children[2].children.single.children)
        a.encoded
    ];

Uint8List _record(List<Uint8List> chain) => DerWriter.sequence([
      DerWriter.integer(BigInt.one),
      DerWriter.sequence([
        DerWriter.sequence([DerWriter.oid('2.16.840.1.101.3.4.2.1')])
      ]),
      DerWriter.sequence([DerWriter.sequence(chain)]),
    ]);
