// Verify ML-KEM-1024 certificate structure per RFC 9935
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.*;

public class VerifyMLKEMCert {
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        
        String certDir = System.getProperty("user.home") + "/Downloads/pqc-ml-kem-1024-key-encipherment/";
        
        System.out.println("=== ML-KEM-1024 Certificate Verification (RFC 9935) ===\n");
        
        // Load CA cert
        X509Certificate caCert = loadCert(certDir + "pqc-root-ca-ml-dsa-87.crt");
        System.out.println("CA Certificate:");
        System.out.println("  Subject: " + caCert.getSubjectX500Principal());
        System.out.println("  Algorithm: " + caCert.getPublicKey().getAlgorithm());
        System.out.println("  Sig Algorithm: " + caCert.getSigAlgName());
        
        // Load ML-KEM cert
        X509Certificate kemCert = loadCert(certDir + "pqc-breachsafe-io-key-encipherment-ml-kem-1024.crt");
        System.out.println("\nML-KEM Certificate:");
        System.out.println("  Subject: " + kemCert.getSubjectX500Principal());
        System.out.println("  Issuer: " + kemCert.getIssuerX500Principal());
        System.out.println("  Public Key Algorithm: " + kemCert.getPublicKey().getAlgorithm());
        System.out.println("  Signature Algorithm: " + kemCert.getSigAlgName());
        System.out.println("  Public Key Size: " + kemCert.getPublicKey().getEncoded().length + " bytes");
        
        // Check keyUsage per RFC 9935
        boolean[] keyUsage = kemCert.getKeyUsage();
        if (keyUsage != null) {
            System.out.println("\nKeyUsage bits (RFC 9935 requires keyEncipherment):");
            String[] usageNames = {"digitalSignature", "nonRepudiation", "keyEncipherment", 
                                   "dataEncipherment", "keyAgreement", "keyCertSign", 
                                   "cRLSign", "encipherOnly", "decipherOnly"};
            for (int i = 0; i < Math.min(keyUsage.length, usageNames.length); i++) {
                if (keyUsage[i]) {
                    System.out.println("  ✓ " + usageNames[i]);
                }
            }
        }
        
        // Verify signature chain
        System.out.println("\n=== RFC 9935 Compliance ===");
        boolean compliant = true;
        boolean sigValid = false;

        System.out.println("\nSignature Verification:");
        try {
            kemCert.verify(caCert.getPublicKey());
            System.out.println("  ✓ ML-KEM cert signature VALID (signed by ML-DSA-87 CA)");
            sigValid = true;
        } catch (Exception e) {
            System.out.println("  ✗ Signature verification failed: " + e.getMessage());
            compliant = false;
        }
        
        // Check 1: Signature valid
        if (sigValid) {
            System.out.println("  ✓ Signature verified against CA");
        } else {
            System.out.println("  ✗ Signature verification failed");
        }

        // Check 2: keyUsage (optional per RFC 9935 §5, but if present must be keyEncipherment only)
        if (keyUsage != null) {
            if (keyUsage[2]) {
                System.out.println("  ✓ keyEncipherment bit set");
            } else {
                System.out.println("  ✗ keyEncipherment bit NOT set (required when keyUsage present)");
                compliant = false;
            }

            // Check 3: digitalSignature MUST NOT be set (ML-KEM cannot sign)
            if (keyUsage[0]) {
                System.out.println("  ✗ digitalSignature bit set (forbidden for KEM)");
                compliant = false;
            } else {
                System.out.println("  ✓ digitalSignature bit NOT set");
            }

            // Check 4: Other forbidden keyUsage bits (nonRepudiation allowed for some uses)
            String[] forbidden = {null, null, null, "dataEncipherment",
                                  "keyAgreement", "keyCertSign", "cRLSign",
                                  "encipherOnly", "decipherOnly"};
            for (int i = 0; i < Math.min(keyUsage.length, forbidden.length); i++) {
                if (keyUsage[i] && forbidden[i] != null) {
                    System.out.println("  ✗ " + forbidden[i] + " bit set (forbidden)");
                    compliant = false;
                }
            }
        } else {
            System.out.println("  ⚠ keyUsage extension absent (optional per RFC 9935 §5)");
        }

        // Check 5: Algorithm OID MUST be ML-KEM
        String pubKeyAlg = kemCert.getPublicKey().getAlgorithm();
        if (pubKeyAlg.equals("ML-KEM-1024") || pubKeyAlg.equals("ML-KEM-768") ||
            pubKeyAlg.equals("ML-KEM-512") || pubKeyAlg.equals("MLKEM1024") ||
            pubKeyAlg.equals("MLKEM768") || pubKeyAlg.equals("MLKEM512")) {
            System.out.println("  ✓ ML-KEM algorithm: " + pubKeyAlg);
        } else {
            System.out.println("  ✗ Invalid algorithm: " + pubKeyAlg + " (must be ML-KEM)");
            compliant = false;
        }
        
        System.out.println("\nResult: " + (compliant ? "RFC 9935 COMPLIANT" : "NOT COMPLIANT"));
        System.exit(compliant ? 0 : 1);
    }
    
    static X509Certificate loadCert(String path) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(path)));
        pem = pem.replace("-----BEGIN CERTIFICATE-----", "")
                 .replace("-----END CERTIFICATE-----", "")
                 .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(pem);
        CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }
}
