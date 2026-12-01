/// RFC 3161 timestamps in pure Dart: build requests and verify responses offline against trust anchors pinned by
/// the caller. This library does not import `dart:io`; the HTTP client lives in `package:chronoseal/io.dart`.
///
/// Revocation (OCSP/CRL) is **not** checked.
library;

export 'src/algorithms.dart' show HashAlgorithm;
export 'src/errors.dart'
    show
        TimeStampVerificationException,
        TsaTransportException,
        VerificationFailure;
export 'src/tsp/request.dart' show TimeStampRequest;
export 'src/tsp/tst_info.dart' show PkiStatus, TstInfo;
export 'src/verifier.dart' show TimeStampVerifier, VerifiedTimeStamp;
export 'src/x509/certificate.dart' show X509Certificate;
