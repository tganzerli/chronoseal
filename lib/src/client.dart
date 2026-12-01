import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'errors.dart';
import 'tsp/request.dart';

/// Sends a DER TimeStampReq to [url] and returns the DER TimeStampResp.
typedef TsaTransport = Future<Uint8List> Function(
    Uri url, Uint8List requestDer);

/// A minimal RFC 3161 HTTP client (RFC 3161 §3.4). It does not retry: retries, proxies and back-off belong to the
/// caller, who can also replace the transport.
final class TsaClient {
  TsaClient(this.url,
      {TsaTransport? transport,
      Duration timeout = const Duration(seconds: 30),
      int maxResponseBytes = 65536})
      : _transport = transport ??
            httpTsaTransport(
                timeout: timeout, maxResponseBytes: maxResponseBytes);

  final Uri url;
  final TsaTransport _transport;

  /// Returns the raw TimeStampResp; verify it with `TimeStampVerifier.verifyResponse` before trusting it.
  Future<Uint8List> request(TimeStampRequest request) =>
      _transport(url, request.encode());
}

/// The default transport, over `dart:io` [HttpClient].
TsaTransport httpTsaTransport(
    {Duration timeout = const Duration(seconds: 30),
    int maxResponseBytes = 65536}) {
  return (Uri url, Uint8List body) async {
    final client = HttpClient()..connectionTimeout = timeout;
    try {
      // One deadline for the whole exchange, so a TSA that trickles bytes cannot hold the caller.
      return await _exchange(client, url, body, maxResponseBytes)
          .timeout(timeout);
    } on TimeoutException {
      throw TsaTransportException('TSA did not answer within $timeout');
    } on TsaTransportException {
      rethrow;
    } on IOException catch (e) {
      // SocketException, HandshakeException/TlsException, HttpException.
      throw TsaTransportException('cannot talk to the TSA: $e');
    } on ArgumentError catch (e) {
      throw TsaTransportException('bad TSA URL: ${e.message}');
    } finally {
      client.close(force: true);
    }
  };
}

Future<Uint8List> _exchange(
    HttpClient client, Uri url, Uint8List body, int maxResponseBytes) async {
  final req = await client.postUrl(url);
  req.headers.contentType = ContentType('application', 'timestamp-query');
  req.contentLength = body.length;
  req.add(body);
  final resp = await req.close();
  if (resp.statusCode != HttpStatus.ok) {
    throw TsaTransportException('TSA answered HTTP ${resp.statusCode}',
        statusCode: resp.statusCode);
  }
  final type = resp.headers.contentType;
  if (type == null || type.mimeType != 'application/timestamp-reply') {
    throw TsaTransportException('unexpected Content-Type ${type?.mimeType}',
        statusCode: resp.statusCode);
  }
  final out = BytesBuilder(copy: false);
  await for (final chunk in resp) {
    out.add(chunk);
    if (out.length > maxResponseBytes) {
      throw TsaTransportException(
          'response larger than $maxResponseBytes bytes');
    }
  }
  return out.takeBytes();
}
