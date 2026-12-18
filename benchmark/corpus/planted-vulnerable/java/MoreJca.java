import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;

public class MoreJca {
    public void run() throws Exception {
        KeyFactory.getInstance("EC"); // marker: java-kf-ec
        KeyPairGenerator.getInstance("Ed25519"); // marker: java-ed25519
        KeyPairGenerator.getInstance("X25519"); // marker: java-x25519
        KeyPairGenerator.getInstance("ML-KEM-768"); // marker: java-mlkem
        Signature.getInstance("SHA256withECDSA"); // marker: java-sig-ecdsa
        Signature.getInstance("SHA256withDSA"); // marker: java-sig-dsa
        Signature.getInstance("ML-DSA-65"); // marker: java-sig-mldsa
        KeyAgreement.getInstance("ECDH"); // marker: java-ka-ecdh
        KEM.getInstance("ML-KEM"); // marker: java-kem
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // marker: java-rsa-oaep
        Cipher.getInstance("DES/CBC/PKCS5Padding"); // marker: java-des
        Cipher.getInstance("AES/GCM/NoPadding"); // marker: neg-java-aes-gcm
        MessageDigest.getInstance("SHA-256"); // marker: neg-java-sha256
        Mac.getInstance("HmacSHA1"); // marker: java-hmac-sha1
        Mac.getInstance("HmacSHA256"); // marker: neg-java-hmac-sha256
    }

    public Object tokens(Object key) {
        Object a = Algorithm.ECDSA384(null, null); // marker: java-ecdsa384
        Object b = new ECDSAAlgorithm("ES256", "SHA256withECDSA", 32, null); // marker: java-ecdsa-ctor
        Object c = SignatureAlgorithm.PS256; // marker: java-jjwt-ps256
        Object d = Jwts.SIG.ES512; // marker: java-jjwt-es512
        Object e = JWSAlgorithm.EdDSA; // marker: java-nimbus-eddsa
        return a;
    }
}
