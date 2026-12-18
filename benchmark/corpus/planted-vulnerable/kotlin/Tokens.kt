import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.Cipher

class Tokens {
    fun keys() {
        KeyPairGenerator.getInstance("RSA") // marker: kt-rsa
        KeyPairGenerator.getInstance("EC") // marker: kt-ec
        Signature.getInstance("SHA384withRSA") // marker: kt-sig-rsa
        Cipher.getInstance("RSA/ECB/PKCS1Padding") // marker: kt-rsa-cipher
        MessageDigest.getInstance("MD5") // marker: kt-md5
    }

    fun tokens(): Any {
        val a = Algorithm.RSA512(null, null) // marker: kt-auth0-rsa
        val b = SignatureAlgorithm.ES256 // marker: kt-jjwt-es256
        return a
    }
}
