import 'dart:io';
import 'dart:typed_data';

import 'package:chronoseal/io.dart';
import 'package:chronoseal/src/der/der.dart';
import 'package:test/test.dart';

import 'support.dart';

Uint8List b(List<int> x) => Uint8List.fromList(x);

void main() {
  group('DER reader is strict', () {
    final malformed = {
      'indefinite length': [0x30, 0x80, 0x00, 0x00],
      'long form below 128': [0x04, 0x81, 0x01, 0x00],
      'length with leading zero': [
        0x04,
        0x82,
        0x00,
        0x81,
        ...List.filled(0x81, 0)
      ],
      'trailing bytes': [0x05, 0x00, 0x00],
      'truncated content': [0x04, 0x05, 0x00],
      'high tag number': [0x1f, 0x22, 0x00],
    };
    malformed.forEach((name, bytes) {
      test(
          name,
          () => expect(() => DerObject.parse(b(bytes)),
              failsWith(VerificationFailure.malformedEncoding)));
    });

    test('INTEGER with redundant leading byte', () {
      expect(() => DerObject.parse(b([0x02, 0x02, 0x00, 0x01])).integer,
          failsWith(VerificationFailure.malformedEncoding));
      expect(() => DerObject.parse(b([0x02, 0x02, 0xff, 0x80])).integer,
          failsWith(VerificationFailure.malformedEncoding));
      expect(DerObject.parse(b([0x02, 0x02, 0x00, 0x80])).integer,
          BigInt.from(128));
      expect(DerObject.parse(b([0x02, 0x01, 0xff])).integer, BigInt.from(-1));
    });
    test('BOOLEAN true must be 0xFF', () {
      expect(() => DerObject.parse(b([0x01, 0x01, 0x01])).boolean,
          failsWith(VerificationFailure.malformedEncoding));
      expect(DerObject.parse(b([0x01, 0x01, 0xff])).boolean, isTrue);
    });
    test('OID arcs', () {
      expect(DerObject.parse(DerWriter.oid('1.2.840.113549.1.9.16.1.4')).oid,
          '1.2.840.113549.1.9.16.1.4');
      expect(DerObject.parse(DerWriter.oid('2.16.840.1.101.3.4.2.1')).oid,
          '2.16.840.1.101.3.4.2.1');
      expect(() => DerObject.parse(b([0x06, 0x02, 0x2a, 0x80])).oid,
          failsWith(VerificationFailure.malformedEncoding));
      expect(() => DerObject.parse(b([0x06, 0x02, 0x80, 0x01])).oid,
          failsWith(VerificationFailure.malformedEncoding));
    });
    test('GeneralizedTime in DER form only', () {
      expect(parseGeneralizedTime('20261201120000Z'),
          DateTime.utc(2026, 12, 1, 12));
      expect(parseGeneralizedTime('20261201120000.25Z'),
          DateTime.utc(2026, 12, 1, 12, 0, 0, 250));
      for (final bad in [
        '20261201120000.250Z',
        '20261201120000',
        '20261201120000+0000',
        '20261301120000Z',
        '20261201120000,5Z'
      ]) {
        expect(() => parseGeneralizedTime(bad),
            failsWith(VerificationFailure.malformedEncoding),
            reason: bad);
      }
    });
    test('the element keeps a view of the original bytes', () {
      final input = b([0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xaa]);
      final seq = DerObject.parse(input);
      expect(seq.children[1].encoded.offsetInBytes, 5);
      input[7] = 0xbb; // a view, not a copy: changing the input shows through
      expect(seq.children[1].encoded.last, 0xbb);
    });
  });

  group('TimeStampRequest', () {
    final digest = Uint8List(32)..[0] = 7;

    test('encodes version, imprint, nonce and certReq', () {
      final req = TimeStampRequest(digest: digest, nonce: BigInt.from(0x1234));
      final c = DerObject.parse(req.encode()).children;
      expect(c[0].integer, BigInt.one);
      expect(c[1].children[0].children.single.oid, HashAlgorithm.sha256.oid,
          reason: 'parameters absent (RFC 5754)');
      expect(c[1].children[1].octets, digest);
      expect(c[2].integer, BigInt.from(0x1234));
      expect(c[3].boolean, isTrue);
      expect(c, hasLength(4));
    });
    test('certReq false and no nonce are omitted', () {
      final c = DerObject.parse(
              TimeStampRequest(digest: digest, certReq: false).encode())
          .children;
      expect(c, hasLength(2));
    });
    test('rejects a digest of the wrong length', () {
      expect(
          () => TimeStampRequest(digest: Uint8List(20)), throwsArgumentError);
    });
    test('random nonces differ and fit 64 bits', () {
      final a = TimeStampRequest.randomNonce();
      final b = TimeStampRequest.randomNonce();
      expect(a, isNot(b));
      expect(a.bitLength, lessThanOrEqualTo(64));
    });
  });

  group('TsaClient', () {
    late HttpServer server;
    late Uri url;
    var contentType = 'application/timestamp-reply';
    var status = 200;
    Uint8List? lastBody;
    String? lastType;
    final tsr = local('rsa_sha256').bytes;

    setUp(() async {
      contentType = 'application/timestamp-reply';
      status = 200;
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      url = Uri.parse('http://127.0.0.1:${server.port}/tsa');
      server.listen((req) async {
        lastType = req.headers.contentType?.mimeType;
        lastBody = Uint8List.fromList(
            await req.fold<List<int>>([], (a, c) => a..addAll(c)));
        req.response
          ..statusCode = status
          ..headers.contentType = ContentType.parse(contentType)
          ..add(tsr);
        await req.response.close();
      });
    });
    tearDown(() => server.close(force: true));

    test('posts the DER request and returns the reply', () async {
      final req = TimeStampRequest(digest: Uint8List(32));
      final out = await TsaClient(url).request(req);
      expect(out, tsr);
      expect(lastType, 'application/timestamp-query');
      expect(lastBody, req.encode());
    });
    test('wrong Content-Type is refused', () async {
      contentType = 'text/html';
      await expectLater(
          TsaClient(url).request(TimeStampRequest(digest: Uint8List(32))),
          throwsA(isA<TsaTransportException>()));
    });
    test('HTTP error is refused', () async {
      status = 503;
      await expectLater(
        TsaClient(url).request(TimeStampRequest(digest: Uint8List(32))),
        throwsA(isA<TsaTransportException>()
            .having((e) => e.statusCode, 'statusCode', 503)),
      );
    });
    test('oversized reply is refused', () async {
      await expectLater(
        TsaClient(url, maxResponseBytes: 100)
            .request(TimeStampRequest(digest: Uint8List(32))),
        throwsA(isA<TsaTransportException>()),
      );
    });
    test('a TSA that trickles bytes is cut at the total deadline', () async {
      final slow = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      slow.listen((req) async {
        await req.drain<void>();
        req.response.headers.contentType =
            ContentType.parse('application/timestamp-reply');
        for (var i = 0; i < 50; i++) {
          req.response.add([0x30]);
          await req.response.flush();
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        await req.response.close();
      });
      final client = TsaClient(Uri.parse('http://127.0.0.1:${slow.port}/'),
          timeout: const Duration(milliseconds: 500));
      await expectLater(client.request(TimeStampRequest(digest: Uint8List(32))),
          throwsA(isA<TsaTransportException>()));
      await slow.close(force: true);
    });
    test('an unsupported URL scheme is a TsaTransportException', () async {
      await expectLater(
          TsaClient(Uri.parse('ftp://127.0.0.1/'))
              .request(TimeStampRequest(digest: Uint8List(32))),
          throwsA(isA<TsaTransportException>()));
    });
    test('custom transport', () async {
      Uri? seen;
      final client = TsaClient(url, transport: (u, body) async {
        seen = u;
        return tsr;
      });
      expect(
          await client.request(TimeStampRequest(digest: Uint8List(32))), tsr);
      expect(seen, url);
    });
  });
}
