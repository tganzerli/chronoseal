// Cross-checks chronoseal's RFC 4998 evidence records against Bouncy Castle (org.bouncycastle.tsp.ers).
// Run through run.sh, never by the test suite.
//
//   from-tsr <tsr> <out.ers>                  BC record whose first archive timestamp is the token in <tsr>
//   renew-request <ers|tsr> <out.tsq>         BC timestamp-renewal request (SHA-256 imprint, certReq)
//   renew <ers|tsr> <renewal.tsr> <out.ers>   BC record with the renewal timestamp appended
//   verify <ers> <digest-hex>                 BC structure checks, presence of the digest, and the newest
//                                             timestamp's signature; prints OK or FAIL: <reason>

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;

import org.bouncycastle.asn1.tsp.ArchiveTimeStamp;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStamp;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.tsp.ers.ERSEvidenceRecordGenerator;
import org.bouncycastle.util.encoders.Hex;

public class ErsCross {
    static DigestCalculatorProvider digests() throws Exception {
        return new JcaDigestCalculatorProviderBuilder().build();
    }

    static ERSEvidenceRecord load(Path p) throws Exception {
        byte[] b = Files.readAllBytes(p);
        if (p.toString().endsWith(".tsr")) {
            TimeStampResponse resp = new TimeStampResponse(b);
            ArchiveTimeStamp ats = new ArchiveTimeStamp(resp.getTimeStampToken().toCMSSignedData().toASN1Structure());
            return new ERSEvidenceRecordGenerator(digests()).generate(new ERSArchiveTimeStamp(ats, digests()));
        }
        return new ERSEvidenceRecord(b, digests());
    }

    public static void main(String[] a) throws Exception {
        switch (a[0]) {
            case "from-tsr" -> Files.write(Path.of(a[2]), load(Path.of(a[1])).getEncoded());
            case "renew-request" -> {
                TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
                gen.setCertReq(true);
                TimeStampRequest req = load(Path.of(a[1])).generateTimeStampRenewalRequest(gen, BigInteger.valueOf(System.nanoTime()));
                Files.write(Path.of(a[2]), req.getEncoded());
                System.out.println(Hex.toHexString(req.getMessageImprintDigest()));
            }
            case "renew" -> {
                TimeStampResponse resp = new TimeStampResponse(Files.readAllBytes(Path.of(a[2])));
                Files.write(Path.of(a[3]), load(Path.of(a[1])).renewTimeStamp(resp).getEncoded());
            }
            case "verify" -> {
                try {
                    ERSEvidenceRecord er = load(Path.of(a[1]));
                    er.validatePresent(false, Hex.decode(a[2]), new Date());
                    X509CertificateHolder signer = er.getSigningCertificate();
                    SignerInformationVerifier v = new JcaSimpleSignerInfoVerifierBuilder().build(signer);
                    er.validate(v);
                    System.out.println("OK");
                } catch (Exception e) {
                    System.out.println("FAIL: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                }
            }
            default -> throw new IllegalArgumentException(a[0]);
        }
    }
}
