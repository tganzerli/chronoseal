import 'dart:convert';
import 'dart:typed_data';

import '../errors.dart';

/// Universal tags used by RFC 3161, RFC 5652 and RFC 5280.
abstract final class DerTag {
  static const int boolean = 0x01;
  static const int integer = 0x02;
  static const int bitString = 0x03;
  static const int octetString = 0x04;
  static const int nullValue = 0x05;
  static const int oid = 0x06;
  static const int utf8String = 0x0c;
  static const int printableString = 0x13;
  static const int t61String = 0x14;
  static const int ia5String = 0x16;
  static const int utcTime = 0x17;
  static const int generalizedTime = 0x18;
  static const int universalString = 0x1c;
  static const int bmpString = 0x1e;
  static const int sequence = 0x30;
  static const int set = 0x31;

  /// Context-specific constructed tag `[n]`.
  static int contextConstructed(int n) => 0xa0 | n;

  /// Context-specific primitive tag `[n]`.
  static int contextPrimitive(int n) => 0x80 | n;
}

Never _malformed(String message) => throw TimeStampVerificationException(
    VerificationFailure.malformedEncoding, message);

/// One DER element: its identifier octet, its content, and the exact bytes it was read from.
///
/// [encoded] is a view of the input, never a re-encoding: signatures are checked over these bytes (RFC 5652 §5.4).
final class DerObject {
  DerObject._(this.tag, this.encoded, this.content);

  /// The identifier octet (class, constructed bit and tag number; only the low-tag-number form is accepted).
  final int tag;

  /// The whole element (identifier, length and content) as it appeared in the input.
  final Uint8List encoded;

  /// The content octets.
  final Uint8List content;

  bool get isConstructed => tag & 0x20 != 0;

  /// Parses [bytes] as exactly one DER element; trailing bytes are rejected.
  static DerObject parse(Uint8List bytes) {
    final (obj, next) = _readAt(bytes, 0, 0);
    if (next != bytes.length) _malformed('trailing bytes after DER element');
    return obj;
  }

  /// Nesting deeper than any certificate or timestamp token needs; bounds recursion on hostile input.
  static const int maxDepth = 32;

  static (DerObject, int) _readAt(Uint8List bytes, int offset, int depth) {
    if (depth > maxDepth) _malformed('nesting deeper than $maxDepth levels');
    if (offset >= bytes.length) _malformed('unexpected end of input');
    final tag = bytes[offset];
    if (tag & 0x1f == 0x1f) {
      _malformed('high tag numbers are not used by these formats');
    }
    var pos = offset + 1;
    if (pos >= bytes.length) _malformed('missing length');
    final first = bytes[pos++];
    int length;
    if (first < 0x80) {
      length = first;
    } else if (first == 0x80) {
      _malformed('indefinite length is not DER');
    } else {
      final n = first & 0x7f;
      if (n > 4) _malformed('length too large');
      if (pos + n > bytes.length) _malformed('truncated length');
      if (bytes[pos] == 0) _malformed('length with leading zero is not DER');
      length = 0;
      for (var i = 0; i < n; i++) {
        length = (length << 8) | bytes[pos++];
      }
      if (length < 0x80) _malformed('long-form length below 128 is not DER');
    }
    if (pos + length > bytes.length) _malformed('truncated content');
    final content = Uint8List.sublistView(bytes, pos, pos + length);
    final encoded = Uint8List.sublistView(bytes, offset, pos + length);
    final obj = DerObject._(tag, encoded, content);
    if (obj.isConstructed) obj._children = _readAll(content, depth + 1);
    return (obj, pos + length);
  }

  static List<DerObject> _readAll(Uint8List bytes, int depth) {
    final out = <DerObject>[];
    var pos = 0;
    while (pos < bytes.length) {
      final (obj, next) = _readAt(bytes, pos, depth);
      out.add(obj);
      pos = next;
    }
    return out;
  }

  List<DerObject>? _children;

  /// The elements inside a constructed element.
  List<DerObject> get children {
    final c = _children;
    if (c == null) {
      _malformed(
          'expected a constructed element, got tag 0x${tag.toRadixString(16)}');
    }
    return c;
  }

  /// Checks the tag and returns this element, so reads chain: `obj.expect(DerTag.sequence).children`.
  DerObject expect(int expectedTag) {
    if (tag != expectedTag) {
      _malformed(
          'expected tag 0x${expectedTag.toRadixString(16)}, got 0x${tag.toRadixString(16)}');
    }
    return this;
  }

  /// The single element wrapped by an explicit context tag.
  DerObject get explicitInner {
    final c = children;
    if (c.length != 1) _malformed('explicit tag must wrap exactly one element');
    return c.single;
  }

  BigInt get integer {
    expect(DerTag.integer);
    return _decodeInteger(content);
  }

  /// INTEGER content under an IMPLICIT tag.
  BigInt get implicitInteger => _decodeInteger(content);

  int get smallInt {
    final v = integer;
    if (v.bitLength > 31) _malformed('integer out of range');
    return v.toInt();
  }

  bool get boolean {
    expect(DerTag.boolean);
    if (content.length != 1) _malformed('BOOLEAN must have one content octet');
    if (content[0] == 0x00) return false;
    if (content[0] == 0xff) return true;
    _malformed('BOOLEAN true must be 0xFF in DER');
  }

  String get oid {
    expect(DerTag.oid);
    return decodeOid(content);
  }

  Uint8List get octets {
    expect(DerTag.octetString);
    return content;
  }

  /// BIT STRING content with zero unused bits (keys and signatures).
  Uint8List get bitStringBytes {
    expect(DerTag.bitString);
    if (content.isEmpty) _malformed('empty BIT STRING');
    if (content[0] != 0) {
      _malformed('BIT STRING with unused bits where whole octets are expected');
    }
    return Uint8List.sublistView(content, 1);
  }

  /// BIT STRING as a list of named bits (keyUsage); bit 0 is the most significant bit of the first octet.
  List<bool> get namedBits {
    expect(DerTag.bitString);
    if (content.isEmpty) _malformed('empty BIT STRING');
    final unused = content[0];
    if (unused > 7 || (content.length == 1 && unused != 0)) {
      _malformed('bad unused-bit count');
    }
    final bits = <bool>[];
    for (var i = 1; i < content.length; i++) {
      for (var b = 7; b >= 0; b--) {
        bits.add(content[i] & (1 << b) != 0);
      }
    }
    final total = bits.length - unused;
    if (unused > 0 && bits.sublist(total).any((x) => x)) {
      _malformed('nonzero unused bits');
    }
    if (total > 0 && !bits[total - 1]) {
      _malformed('named BIT STRING with trailing zero bits is not DER');
    }
    return bits.sublist(0, total);
  }

  void expectNull() {
    expect(DerTag.nullValue);
    if (content.isNotEmpty) _malformed('NULL with content');
  }

  /// UTCTime or GeneralizedTime, as a UTC [DateTime].
  DateTime get time {
    if (content.any((b) => b > 0x7f)) _malformed('non-ASCII byte in a time');
    final s = ascii.decode(content);
    if (tag == DerTag.utcTime) return _parseUtcTime(s);
    if (tag == DerTag.generalizedTime) return parseGeneralizedTime(s);
    _malformed('expected a time, got tag 0x${tag.toRadixString(16)}');
  }
}

BigInt _decodeInteger(Uint8List c) {
  if (c.isEmpty) _malformed('empty INTEGER');
  if (c.length > 1) {
    if (c[0] == 0x00 && c[1] & 0x80 == 0) {
      _malformed('INTEGER with redundant leading 0x00');
    }
    if (c[0] == 0xff && c[1] & 0x80 != 0) {
      _malformed('INTEGER with redundant leading 0xFF');
    }
  }
  var v = BigInt.zero;
  for (final b in c) {
    v = (v << 8) | BigInt.from(b);
  }
  if (c[0] & 0x80 != 0) v -= BigInt.one << (8 * c.length);
  return v;
}

String decodeOid(Uint8List c) {
  if (c.isEmpty) _malformed('empty OID');
  final arcs = <BigInt>[];
  var v = BigInt.zero;
  var started = false;
  for (var i = 0; i < c.length; i++) {
    final b = c[i];
    if (!started && b == 0x80) {
      _malformed('OID arc with leading 0x80 is not DER');
    }
    started = true;
    v = (v << 7) | BigInt.from(b & 0x7f);
    if (b & 0x80 == 0) {
      arcs.add(v);
      v = BigInt.zero;
      started = false;
    } else if (i == c.length - 1) {
      _malformed('truncated OID');
    }
  }
  final first = arcs.first;
  final BigInt a;
  final BigInt b;
  if (first < BigInt.from(40)) {
    a = BigInt.zero;
    b = first;
  } else if (first < BigInt.from(80)) {
    a = BigInt.one;
    b = first - BigInt.from(40);
  } else {
    a = BigInt.two;
    b = first - BigInt.from(80);
  }
  return [a, b, ...arcs.skip(1)].join('.');
}

DateTime _parseUtcTime(String s) {
  final m =
      RegExp(r'^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$').firstMatch(s);
  if (m == null) _malformed('UTCTime must be YYMMDDHHMMSSZ in DER');
  final yy = int.parse(m.group(1)!);
  final year = yy >= 50 ? 1900 + yy : 2000 + yy; // RFC 5280 §4.1.2.5.1
  return _checkedUtc(year, m, 2);
}

/// GeneralizedTime in DER form: `YYYYMMDDHHMMSS[.f+]Z`, no trailing zeros in the fraction.
DateTime parseGeneralizedTime(String s) {
  final m =
      RegExp(r'^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$')
          .firstMatch(s);
  if (m == null) {
    _malformed('GeneralizedTime must be YYYYMMDDHHMMSS[.fff]Z in DER');
  }
  final base = _checkedUtc(int.parse(m.group(1)!), m, 2);
  final frac = m.group(7);
  if (frac == null) return base;
  final micros = int.parse(frac.padRight(6, '0').substring(0, 6));
  return base.add(Duration(microseconds: micros));
}

DateTime _checkedUtc(int year, RegExpMatch m, int firstGroup) {
  final mo = int.parse(m.group(firstGroup)!);
  final d = int.parse(m.group(firstGroup + 1)!);
  final h = int.parse(m.group(firstGroup + 2)!);
  final mi = int.parse(m.group(firstGroup + 3)!);
  final se = int.parse(m.group(firstGroup + 4)!);
  final t = DateTime.utc(year, mo, d, h, mi, se);
  if (t.month != mo ||
      t.day != d ||
      t.hour != h ||
      t.minute != mi ||
      t.second != se) {
    _malformed('time field out of range');
  }
  return t;
}

/// Minimal DER writer for the request side.
abstract final class DerWriter {
  static Uint8List tlv(int tag, List<int> content) {
    final len = content.length;
    final List<int> lenBytes;
    if (len < 0x80) {
      lenBytes = [len];
    } else {
      final b = <int>[];
      var l = len;
      while (l > 0) {
        b.insert(0, l & 0xff);
        l >>= 8;
      }
      lenBytes = [0x80 | b.length, ...b];
    }
    return Uint8List.fromList([tag, ...lenBytes, ...content]);
  }

  static Uint8List sequence(List<Uint8List> items) =>
      tlv(DerTag.sequence, [for (final i in items) ...i]);

  static Uint8List integer(BigInt v) {
    if (v.isNegative) {
      throw ArgumentError.value(v, 'v', 'negative integers are not written');
    }
    final bytes = <int>[];
    var x = v;
    do {
      bytes.insert(0, (x & BigInt.from(0xff)).toInt());
      x >>= 8;
    } while (x > BigInt.zero);
    if (bytes[0] & 0x80 != 0) bytes.insert(0, 0);
    return tlv(DerTag.integer, bytes);
  }

  static Uint8List boolean(bool v) => tlv(DerTag.boolean, [v ? 0xff : 0x00]);

  static Uint8List octetString(List<int> v) => tlv(DerTag.octetString, v);

  static Uint8List oid(String dotted) {
    final arcs = dotted.split('.').map(BigInt.parse).toList();
    if (arcs.length < 2) throw ArgumentError.value(dotted, 'dotted');
    final out = <int>[];
    void arc(BigInt a) {
      final chunk = <int>[(a & BigInt.from(0x7f)).toInt()];
      a >>= 7;
      while (a > BigInt.zero) {
        chunk.insert(0, 0x80 | (a & BigInt.from(0x7f)).toInt());
        a >>= 7;
      }
      out.addAll(chunk);
    }

    arc(arcs[0] * BigInt.from(40) + arcs[1]);
    arcs.skip(2).forEach(arc);
    return tlv(DerTag.oid, out);
  }
}
