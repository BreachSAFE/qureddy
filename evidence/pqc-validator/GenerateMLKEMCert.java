// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Generate ML-KEM-1024 certificate signed by ML-DSA-87 CA
// Per RFC 9935 (ML-KEM in X.509) and RFC 9629 (CMS KEM)
//
// Usage: java -cp "bcprov-jdk18on-1.87.jar:bcpkix-jdk18on-1.87.jar:bcutil-jdk18on-1.87.jar:." \
//        GenerateMLKEMCert

import java.io.FileOutputStream;
import java.io.FileWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Base64;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;

public class GenerateMLKEMCert {

    private static final String OUTPUT_DIR = System.getProperty("user.home") + "/Downloads/pqc-ml-kem-1024-key-encipherment/";

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        System.out.println("=== BreachSAFE PQC Certificate Generator ===");
        System.out.println("RFC 9935: ML-KEM in X.509");
        System.out.println("RFC 9629: CMS KEMRecipientInfo");
        System.out.println();

        // Create output directory
        new java.io.File(OUTPUT_DIR).mkdirs();

        // 1. Generate ML-DSA-87 CA keypair (for signing)
        System.out.println("1. Generating ML-DSA-87 CA keypair...");
        KeyPairGenerator mlDsaKpGen = KeyPairGenerator.getInstance("ML-DSA", "BC");
        mlDsaKpGen.initialize(MLDSAParameterSpec.ml_dsa_87);
        KeyPair caKeyPair = mlDsaKpGen.generateKeyPair();

        // 2. Create self-signed CA certificate
        System.out.println("2. Creating ML-DSA-87 CA certificate...");
        X500Name caSubject = new X500Name("CN=BreachSAFE PQC Root CA,O=BreachSAFE,OU=CRYSP PKI,C=US");

        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + 365L * 24 * 60 * 60 * 1000); // 1 year

        X509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(
            caSubject,
            BigInteger.valueOf(System.currentTimeMillis()),
            notBefore,
            notAfter,
            caSubject,
            caKeyPair.getPublic()
        );

        // CA extensions: keyCertSign, cRLSign
        caBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        caBuilder.addExtension(Extension.keyUsage, true,
            new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        var ids = new org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils();
        caBuilder.addExtension(Extension.subjectKeyIdentifier, false,
            ids.createSubjectKeyIdentifier(caKeyPair.getPublic()));

        ContentSigner caSigner = new JcaContentSignerBuilder("ML-DSA-87").setProvider("BC").build(caKeyPair.getPrivate());
        X509Certificate caCert = new JcaX509CertificateConverter().setProvider("BC")
            .getCertificate(caBuilder.build(caSigner));

        // 3. Generate ML-KEM-1024 keypair (for key encapsulation)
        System.out.println("3. Generating ML-KEM-1024 keypair...");
        KeyPairGenerator mlKemKpGen = KeyPairGenerator.getInstance("ML-KEM", "BC");
        mlKemKpGen.initialize(MLKEMParameterSpec.ml_kem_1024);
        KeyPair kemKeyPair = mlKemKpGen.generateKeyPair();

        // 4. Create ML-KEM certificate signed by ML-DSA CA
        // Per RFC 9935 Section 5: keyUsage MUST be keyEncipherment
        System.out.println("4. Creating ML-KEM-1024 certificate (keyEncipherment)...");
        X500Name kemSubject = new X500Name("CN=pqc.breachsafe.io,O=BreachSAFE,OU=CRYSP PKI,C=US");

        X509v3CertificateBuilder kemBuilder = new JcaX509v3CertificateBuilder(
            caSubject,  // issuer
            BigInteger.valueOf(System.currentTimeMillis() + 1),
            notBefore,
            notAfter,
            kemSubject,
            kemKeyPair.getPublic()
        );

        // RFC 9935: ML-KEM certificates use keyEncipherment
        kemBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        kemBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyEncipherment));

        // Sign with ML-DSA-87 CA
        kemBuilder.addExtension(Extension.authorityKeyIdentifier, false,
            ids.createAuthorityKeyIdentifier(caKeyPair.getPublic()));

        X509Certificate kemCert = new JcaX509CertificateConverter().setProvider("BC")
            .getCertificate(kemBuilder.build(caSigner));

        // 5. Write certificates and keys
        System.out.println("5. Writing files to " + OUTPUT_DIR);

        // CA cert
        writePEM(OUTPUT_DIR + "pqc-root-ca-ml-dsa-87.crt", "CERTIFICATE", caCert.getEncoded());
        writePEM(OUTPUT_DIR + "pqc-root-ca-ml-dsa-87.key", "PRIVATE KEY", caKeyPair.getPrivate().getEncoded());

        // ML-KEM cert
        writePEM(OUTPUT_DIR + "pqc-breachsafe-io-key-encipherment-ml-kem-1024.crt", "CERTIFICATE", kemCert.getEncoded());
        writePEM(OUTPUT_DIR + "pqc-breachsafe-io-key-encipherment-ml-kem-1024.key", "PRIVATE KEY", kemKeyPair.getPrivate().getEncoded());

        // 6. Verify
        System.out.println();
        System.out.println("=== Generated Certificates ===");
        System.out.println();
        System.out.println("CA Certificate (ML-DSA-87):");
        System.out.println("  Subject: " + caCert.getSubjectX500Principal());
        System.out.println("  Algorithm: " + caCert.getPublicKey().getAlgorithm());
        System.out.println("  KeyUsage: keyCertSign, cRLSign");
        System.out.println();
        System.out.println("KEM Certificate (ML-KEM-1024):");
        System.out.println("  Subject: " + kemCert.getSubjectX500Principal());
        System.out.println("  Issuer: " + kemCert.getIssuerX500Principal());
        System.out.println("  Algorithm: " + kemCert.getPublicKey().getAlgorithm());
        System.out.println("  Signed with: " + kemCert.getSigAlgName());
        System.out.println("  KeyUsage: keyEncipherment (RFC 9935)");
        System.out.println();
        System.out.println("Files created:");
        System.out.println("  " + OUTPUT_DIR + "pqc-root-ca-ml-dsa-87.crt");
        System.out.println("  " + OUTPUT_DIR + "pqc-root-ca-ml-dsa-87.key");
        System.out.println("  " + OUTPUT_DIR + "pqc-breachsafe-io-key-encipherment-ml-kem-1024.crt");
        System.out.println("  " + OUTPUT_DIR + "pqc-breachsafe-io-key-encipherment-ml-kem-1024.key");
    }

    private static void writePEM(String filename, String type, byte[] data) throws Exception {
        try (FileWriter fw = new FileWriter(filename)) {
            fw.write("-----BEGIN " + type + "-----\n");
            String base64 = Base64.getEncoder().encodeToString(data);
            for (int i = 0; i < base64.length(); i += 64) {
                fw.write(base64.substring(i, Math.min(i + 64, base64.length())));
                fw.write("\n");
            }
            fw.write("-----END " + type + "-----\n");
        }
    }
}
