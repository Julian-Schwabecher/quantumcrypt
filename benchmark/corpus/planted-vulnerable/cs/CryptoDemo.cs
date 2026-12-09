using System.Security.Cryptography;

public class CryptoDemo {
    public void Run() {
        RSA.Create(2048); // marker: cs-rsa
        ECDsa.Create(); // marker: cs-ecdsa
        ECDiffieHellman.Create(); // marker: cs-ecdh
        MD5.Create(); // marker: cs-md5
        SHA1.Create(); // marker: cs-sha1
        TripleDES.Create(); // marker: cs-3des
    }
}
