import 'dart:convert';
import 'dart:typed_data';

import '../algorithms.dart';
import '../der/der.dart';
import '../errors.dart';

Never _bad(String m) => throw TimeStampVerificationException(
    VerificationFailure.malformedEncoding, m);

/// PKIStatus values (RFC 3161 §2.4.2).
enum PkiStatus {
  granted,
  grantedWithMods,
  rejection,
  waiting,
  revocationWarning,
  revocationNotification
}

/// The status part of a TimeStampResp.
final class StatusInfo {
  StatusInfo._(this.status, this.statusText, this.failInfo);

  factory StatusInfo._parse(DerObject obj) {
    final c = obj.expect(DerTag.sequence).children;
    if (c.isEmpty || c.length > 3) _bad('bad PKIStatusInfo');
    final code = c[0].smallInt;
    if (code < 0 || code >= PkiStatus.values.length) {
      _bad('unknown PKIStatus $code');
    }
    var i = 1;
    final text = <String>[];
    if (i < c.length && c[i].tag == DerTag.sequence) {
      for (final s in c[i++].children) {
        text.add(utf8.decode(s.expect(DerTag.utf8String).content,
            allowMalformed: true));
      }
    }
    List<bool>? fail;
    if (i < c.length) fail = c[i++].namedBits;
    if (i != c.length) _bad('bad PKIStatusInfo');
    return StatusInfo._(PkiStatus.values[code], text, fail);
  }

  final PkiStatus status;
  final List<String> statusText;

  /// PKIFailureInfo bits, when the TSA sent them.
  final List<bool>? failInfo;
}

/// A TimeStampResp: the status and, when granted, the token (a CMS ContentInfo).
final class TimeStampResponse {
  TimeStampResponse._(this.status, this.token);

  factory TimeStampResponse.parse(Uint8List der) {
    final c = DerObject.parse(der).expect(DerTag.sequence).children;
    if (c.isEmpty || c.length > 2) _bad('bad TimeStampResp');
    return TimeStampResponse._(
        StatusInfo._parse(c[0]), c.length == 2 ? c[1] : null);
  }

  final StatusInfo status;
  final DerObject? token;
}

/// The signed content of a timestamp token (RFC 3161 §2.4.2).
final class TstInfo {
  TstInfo._({
    required this.policy,
    required this.hashAlgorithm,
    required this.hashedMessage,
    required this.serialNumber,
    required this.genTime,
    required this.nonce,
    required this.accuracy,
    required this.ordering,
  });

  factory TstInfo.parse(Uint8List der) {
    final c = DerObject.parse(der).expect(DerTag.sequence).children;
    if (c.length < 5) _bad('TSTInfo too short');
    if (c[0].smallInt != 1) _bad('TSTInfo version must be 1');
    final policy = c[1].oid;
    final mi = c[2].expect(DerTag.sequence).children;
    if (mi.length != 2) _bad('bad MessageImprint');
    final hash = readHashAlgorithm(mi[0]);
    final hashed = mi[1].octets;
    final serial = c[3].integer;
    final genTime = c[4].expect(DerTag.generalizedTime).time;
    var i = 5;
    Duration? accuracy;
    if (i < c.length && c[i].tag == DerTag.sequence) {
      accuracy = _accuracy(c[i++]);
    }
    var ordering = false;
    if (i < c.length && c[i].tag == DerTag.boolean) {
      ordering = c[i++].boolean;
      if (!ordering) _bad('ordering=FALSE must be omitted in DER');
    }
    BigInt? nonce;
    if (i < c.length && c[i].tag == DerTag.integer) nonce = c[i++].integer;
    if (i < c.length && c[i].tag == DerTag.contextConstructed(0)) {
      i++; // tsa name: informational
    }
    if (i < c.length && c[i].tag == DerTag.contextConstructed(1)) {
      for (final e in c[i++].children) {
        final ec = e.expect(DerTag.sequence).children;
        if (ec.length == 3 && ec[1].boolean) {
          throw TimeStampVerificationException(
            VerificationFailure.unexpectedContent,
            'TSTInfo carries critical extension ${ec[0].oid}',
          );
        }
      }
    }
    if (i != c.length) _bad('unexpected fields in TSTInfo');
    return TstInfo._(
      policy: policy,
      hashAlgorithm: hash,
      hashedMessage: hashed,
      serialNumber: serial,
      genTime: genTime,
      nonce: nonce,
      accuracy: accuracy,
      ordering: ordering,
    );
  }

  final String policy;
  final HashAlgorithm hashAlgorithm;
  final Uint8List hashedMessage;
  final BigInt serialNumber;
  final DateTime genTime;
  final BigInt? nonce;
  final Duration? accuracy;
  final bool ordering;
}

Duration _accuracy(DerObject obj) {
  var seconds = 0;
  var millis = 0;
  var micros = 0;
  for (final f in obj.children) {
    if (f.tag == DerTag.integer) {
      seconds = f.smallInt;
    } else if (f.tag == DerTag.contextPrimitive(0)) {
      millis = f.implicitInteger.toInt();
    } else if (f.tag == DerTag.contextPrimitive(1)) {
      micros = f.implicitInteger.toInt();
    } else {
      _bad('bad Accuracy');
    }
  }
  if (millis < 0 || millis > 999 || micros < 0 || micros > 999 || seconds < 0) {
    _bad('Accuracy out of range');
  }
  return Duration(seconds: seconds, milliseconds: millis, microseconds: micros);
}
