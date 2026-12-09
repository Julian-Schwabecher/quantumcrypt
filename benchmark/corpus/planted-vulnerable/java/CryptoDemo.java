import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class CryptoDemo {
    public void run() throws Exception {
        KeyPairGenerator.getInstance("RSA"); // marker: java-rsa
        KeyPairGenerator.getInstance("EC"); // marker: java-ec
        KeyPairGenerator.getInstance("DSA"); // marker: java-dsa
        KeyPairGenerator.getInstance("DiffieHellman"); // marker: java-dh
        Signature.getInstance("SHA256withRSA"); // marker: java-sig-rsa
        MessageDigest.getInstance("SHA-1"); // marker: java-sha1
        MessageDigest.getInstance("MD5"); // marker: java-md5
        Cipher.getInstance("DESede/CBC/PKCS5Padding"); // marker: java-3des
        KeyGenerator.getInstance("AES").init(128); // marker: java-aes128
        String note = "RSA is mentioned only here"; // marker: neg-java-string
    }
}
