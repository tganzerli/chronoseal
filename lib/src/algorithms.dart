import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'der/der.dart';
import 'errors.dart';
import 'oids.dart';

/// Hash algorithms accepted for message imprints and CMS digests.
enum HashAlgorithm {
  sha256(Oid.sha256, 32, '0609608648016503040201'),
  sha384(Oid.sha384, 48, '0609608648016503040202'),
  sha512(Oid.sha512, 64, '0609608648016503040203');

  const HashAlgorithm(this.oid, this.length, this._digestInfoHex);

  final String oid;

  /// Digest length in bytes.
  final int length;
  final String _digestInfoHex;

  Digest newDigest() => switch (this) {
        HashAlgorithm.sha256 => SHA256Digest(),
        HashAlgorithm.sha384 => SHA384Digest(),
        HashAlgorithm.sha512 => SHA512Digest(),
      };

  Uint8List hash(List<int> data) =>
      newDigest().process(Uint8List.fromList(data));

  static HashAlgorithm? fromOid(String oid) {
    for (final h in values) {
      if (h.oid == oid) return h;
    }
    return null;
  }
}

Never _unsupported(String message) => throw TimeStampVerificationException(
    VerificationFailure.unsupportedAlgorithm, message);

/// Reads an AlgorithmIdentifier for a hash: the OID, with parameters absent or NULL (RFC 5754 §2).
HashAlgorithm readHashAlgorithm(DerObject algId) {
  final c = algId.expect(DerTag.sequence).children;
  if (c.isEmpty || c.length > 2) {
    throw TimeStampVerificationException(
        VerificationFailure.malformedEncoding, 'bad AlgorithmIdentifier');
  }
  final oid = c[0].oid;
  if (c.length == 2) c[1].expectNull();
  final h = HashAlgorithm.fromOid(oid);
  if (h == null) _unsupported('hash algorithm $oid is not accepted');
  return h;
}

/// SHA-1, only for the certificate hash of an ESS signingCertificate (v1) attribute.
Uint8List sha1(List<int> data) =>
    SHA1Digest().process(Uint8List.fromList(data));

/// A subject public key, already decoded.
sealed class PublicKeyInfo {
  static PublicKeyInfo parse(DerObject spki) {
    final c = spki.expect(DerTag.sequence).children;
    if (c.length != 2) {
      throw TimeStampVerificationException(
          VerificationFailure.malformedEncoding, 'bad SubjectPublicKeyInfo');
    }
    final alg = c[0].expect(DerTag.sequence).children;
    if (alg.isEmpty || alg.length > 2) {
      throw TimeStampVerificationException(
          VerificationFailure.malformedEncoding, 'bad key AlgorithmIdentifier');
    }
    final algOid = alg[0].oid;
    final keyBytes = c[1].bitStringBytes;
    switch (algOid) {
      case Oid.rsaEncryption:
      case Oid.rsassaPss:
        final k = DerObject.parse(keyBytes).expect(DerTag.sequence).children;
        if (k.length != 2) {
          throw TimeStampVerificationException(
              VerificationFailure.malformedEncoding, 'bad RSAPublicKey');
        }
        final n = k[0].integer;
        final e = k[1].integer;
        if (n.isNegative || n.bitLength < 2048 || n.bitLength > 16384) {
          _unsupported('RSA modulus outside 2048..16384 bits is not accepted');
        }
        // RFC 8017 §3.1: odd e ≥ 3; capped so a hostile exponent cannot make verification slow.
        if (e < BigInt.from(3) || e.isEven || e.bitLength > 256) {
          _unsupported('RSA public exponent out of range');
        }
        return RsaKey(RSAPublicKey(n, e));
      case Oid.ecPublicKey:
        if (alg.length != 2) _unsupported('EC key without named curve');
        final curveOid = alg[1].oid;
        final ECDomainParameters domain = switch (curveOid) {
          Oid.p256 => ECCurve_secp256r1(),
          Oid.p384 => ECCurve_secp384r1(),
          _ => _unsupported('EC curve $curveOid is not accepted'),
        };
        final ECPoint? q;
        try {
          q = domain.curve.decodePoint(keyBytes);
        } catch (_) {
          throw TimeStampVerificationException(
              VerificationFailure.malformedEncoding, 'bad EC point');
        }
        if (q == null || q.isInfinity || !_onCurve(q, domain)) {
          throw TimeStampVerificationException(
              VerificationFailure.malformedEncoding, 'bad EC point');
        }
        return EcKey(ECPublicKey(q, domain));
      default:
        _unsupported('public key algorithm $algOid is not accepted');
    }
  }
}

final class RsaKey extends PublicKeyInfo {
  RsaKey(this.key);
  final RSAPublicKey key;
}

final class EcKey extends PublicKeyInfo {
  EcKey(this.key);
  final ECPublicKey key;
}

bool _onCurve(ECPoint q, ECDomainParameters domain) {
  final x = q.x!;
  final y = q.y!;
  final c = domain.curve;
  return y * y == x * x * x + c.a! * x + c.b!;
}

/// Verifies [signature] over [data] with [key], for the algorithm in [sigAlg].
///
/// [digestHint] is the CMS SignerInfo digestAlgorithm, used when [sigAlg] is plain `rsaEncryption` (RFC 5652 §5.3
/// allows it; the hash then comes from the digest algorithm). Returns normally only when the signature verifies.
void verifySignature({
  required DerObject sigAlg,
  required Uint8List data,
  required Uint8List signature,
  required PublicKeyInfo key,
  required String what,
  HashAlgorithm? digestHint,
}) {
  bool ok;
  try {
    ok = _verify(sigAlg, data, signature, key, digestHint);
  } on TimeStampVerificationException {
    rethrow;
  } on Object catch (e) {
    // pointycastle reports malformed signatures and key/parameter mismatches by throwing
    // (ArgumentError, RangeError, StateError); none of them is a valid signature.
    if (e is! ArgumentError && e is! RangeError && e is! StateError) rethrow;
    throw TimeStampVerificationException(VerificationFailure.signatureInvalid,
        '$what: signature does not verify (${e.runtimeType})');
  }
  if (!ok) {
    throw TimeStampVerificationException(VerificationFailure.signatureInvalid,
        '$what: signature does not verify');
  }
}

bool _verify(DerObject sigAlg, Uint8List data, Uint8List signature,
    PublicKeyInfo key, HashAlgorithm? digestHint) {
  final c = sigAlg.expect(DerTag.sequence).children;
  if (c.isEmpty || c.length > 2) {
    throw TimeStampVerificationException(VerificationFailure.malformedEncoding,
        'bad signature AlgorithmIdentifier');
  }
  final oid = c[0].oid;
  final params = c.length == 2 ? c[1] : null;

  bool ok;
  switch (oid) {
    case Oid.sha256WithRsa ||
          Oid.sha384WithRsa ||
          Oid.sha512WithRsa ||
          Oid.rsaEncryption:
      if (params != null) params.expectNull();
      final h = switch (oid) {
        Oid.sha256WithRsa => HashAlgorithm.sha256,
        Oid.sha384WithRsa => HashAlgorithm.sha384,
        Oid.sha512WithRsa => HashAlgorithm.sha512,
        _ => digestHint ??
            _unsupported('rsaEncryption signature without a digest algorithm'),
      };
      if (digestHint != null && digestHint != h) {
        _unsupported('signature hash differs from the digest algorithm');
      }
      final k = _rsaKey(key);
      _checkRsaLength(k, signature);
      final signer = RSASigner(h.newDigest(), h._digestInfoHex)
        ..init(false, PublicKeyParameter<RSAPublicKey>(k));
      ok = signer.verifySignature(data, RSASignature(signature));
    case Oid.rsassaPss:
      if (params == null) _unsupported('RSASSA-PSS without parameters');
      final pss = _PssParams.parse(params);
      if (digestHint != null && digestHint != pss.hash) {
        _unsupported('PSS hash differs from the digest algorithm');
      }
      final k = _rsaKey(key);
      _checkRsaLength(k, signature);
      // RFC 8017 §9.1.2: emLen ≥ hLen + sLen + 2.
      final emLen = (k.modulus!.bitLength - 1 + 7) ~/ 8;
      if (pss.hash.length + pss.saltLength + 2 > emLen) {
        _unsupported('PSS salt length too large for the key');
      }
      final signer =
          PSSSigner(RSAEngine(), pss.hash.newDigest(), pss.mgfHash.newDigest())
            ..init(
              false,
              ParametersWithSaltConfiguration(
                PublicKeyParameter<RSAPublicKey>(k),
                _unusedRandom,
                pss.saltLength,
              ),
            );
      ok = signer.verifySignature(data, PSSSignature(signature));
    case Oid.ecdsaWithSha256 || Oid.ecdsaWithSha384 || Oid.ecdsaWithSha512:
      if (params != null) {
        _unsupported('ECDSA AlgorithmIdentifier must not carry parameters');
      }
      final h = switch (oid) {
        Oid.ecdsaWithSha256 => HashAlgorithm.sha256,
        Oid.ecdsaWithSha384 => HashAlgorithm.sha384,
        _ => HashAlgorithm.sha512,
      };
      if (digestHint != null && digestHint != h) {
        _unsupported('signature hash differs from the digest algorithm');
      }
      if (key is! EcKey) _unsupported('ECDSA signature with a non-EC key');
      final rs = DerObject.parse(signature).expect(DerTag.sequence).children;
      if (rs.length != 2) {
        throw TimeStampVerificationException(
            VerificationFailure.malformedEncoding, 'bad ECDSA signature');
      }
      final signer = ECDSASigner(h.newDigest())
        ..init(false, PublicKeyParameter<ECPublicKey>(key.key));
      ok = signer.verifySignature(
          data, ECSignature(rs[0].integer, rs[1].integer));
    default:
      _unsupported('signature algorithm $oid is not accepted');
  }
  return ok;
}

RSAPublicKey _rsaKey(PublicKeyInfo key) =>
    key is RsaKey ? key.key : _unsupported('RSA signature with a non-RSA key');

void _checkRsaLength(RSAPublicKey k, Uint8List signature) {
  if (signature.length != (k.modulus!.bitLength + 7) ~/ 8) {
    throw TimeStampVerificationException(VerificationFailure.signatureInvalid,
        'RSA signature length differs from the modulus');
  }
}

/// PSS verification never draws randomness; pointycastle still requires a source in the parameters.
final SecureRandom _unusedRandom = FortunaRandom()
  ..seed(KeyParameter(Uint8List(32)));

final class _PssParams {
  _PssParams(this.hash, this.mgfHash, this.saltLength);

  final HashAlgorithm hash;
  final HashAlgorithm mgfHash;
  final int saltLength;

  /// RSASSA-PSS-params (RFC 4055 §3.1). The SHA-1 defaults are rejected, so every field must be explicit except the
  /// trailer field.
  static _PssParams parse(DerObject params) {
    HashAlgorithm? hash;
    HashAlgorithm? mgfHash;
    int? salt;
    var lastTag = -1;
    for (final f in params.expect(DerTag.sequence).children) {
      if (f.tag <= lastTag) {
        throw TimeStampVerificationException(
            VerificationFailure.malformedEncoding,
            'PSS parameters out of order');
      }
      lastTag = f.tag;
      switch (f.tag) {
        case 0xa0:
          hash = readHashAlgorithm(f.explicitInner);
        case 0xa1:
          final mgf = f.explicitInner.expect(DerTag.sequence).children;
          if (mgf.length != 2 || mgf[0].oid != Oid.mgf1) {
            _unsupported('PSS mask generation other than MGF1');
          }
          mgfHash = readHashAlgorithm(mgf[1]);
        case 0xa2:
          salt = f.explicitInner.smallInt;
        case 0xa3:
          if (f.explicitInner.smallInt != 1) {
            _unsupported('PSS trailer field other than 1');
          }
        default:
          throw TimeStampVerificationException(
              VerificationFailure.malformedEncoding, 'unknown PSS parameter');
      }
    }
    if (hash == null || mgfHash == null) {
      _unsupported('PSS with SHA-1 defaults is not accepted');
    }
    if (mgfHash != hash) {
      _unsupported('PSS with MGF1 hash different from the message hash');
    }
    final s = salt ?? 20;
    if (s < 0 || s > 512) _unsupported('PSS salt length out of range');
    return _PssParams(hash, mgfHash, s);
  }
}
