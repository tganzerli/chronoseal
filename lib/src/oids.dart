/// Object identifiers used by RFC 3161, RFC 5652, RFC 5816 and RFC 5280.
abstract final class Oid {
  // Hashes (RFC 5754, RFC 3279).
  static const sha1 = '1.3.14.3.2.26';
  static const sha256 = '2.16.840.1.101.3.4.2.1';
  static const sha384 = '2.16.840.1.101.3.4.2.2';
  static const sha512 = '2.16.840.1.101.3.4.2.3';

  // RSA (RFC 8017, RFC 4055).
  static const rsaEncryption = '1.2.840.113549.1.1.1';
  static const sha256WithRsa = '1.2.840.113549.1.1.11';
  static const sha384WithRsa = '1.2.840.113549.1.1.12';
  static const sha512WithRsa = '1.2.840.113549.1.1.13';
  static const rsassaPss = '1.2.840.113549.1.1.10';
  static const mgf1 = '1.2.840.113549.1.1.8';

  // ECDSA (RFC 5758, RFC 5480).
  static const ecPublicKey = '1.2.840.10045.2.1';
  static const ecdsaWithSha256 = '1.2.840.10045.4.3.2';
  static const ecdsaWithSha384 = '1.2.840.10045.4.3.3';
  static const ecdsaWithSha512 = '1.2.840.10045.4.3.4';
  static const p256 = '1.2.840.10045.3.1.7';
  static const p384 = '1.3.132.0.34';

  // CMS (RFC 5652) and TSP (RFC 3161).
  static const signedData = '1.2.840.113549.1.7.2';
  static const tstInfo = '1.2.840.113549.1.9.16.1.4';
  static const contentType = '1.2.840.113549.1.9.3';
  static const messageDigest = '1.2.840.113549.1.9.4';
  static const signingTime = '1.2.840.113549.1.9.5';
  static const signingCertificate =
      '1.2.840.113549.1.9.16.2.12'; // RFC 2634 (ESS v1)
  static const signingCertificateV2 = '1.2.840.113549.1.9.16.2.47'; // RFC 5035

  // X.509 extensions (RFC 5280).
  static const basicConstraints = '2.5.29.19';
  static const keyUsage = '2.5.29.15';
  static const extKeyUsage = '2.5.29.37';
  static const subjectKeyIdentifier = '2.5.29.14';
  static const authorityKeyIdentifier = '2.5.29.35';
  static const certificatePolicies = '2.5.29.32';
  static const subjectAltName = '2.5.29.17';
  static const nameConstraints = '2.5.29.30';
  static const policyConstraints = '2.5.29.36';
  static const inhibitAnyPolicy = '2.5.29.54';
  static const timeStamping = '1.3.6.1.5.5.7.3.8';
}
