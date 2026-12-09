using System.Security.Cryptography;

public class MoreCrypto {
    public byte[] Sign(RSA key, byte[] data, HashAlgorithmName hash) {
        return key.SignData(data, hash, RSASignaturePadding.Pkcs1); // marker: cs-rsa-pad
    }

    public object Ml(MLDsaAlgorithm algorithm, byte[] seed) {
        return MLDsa.ImportMLDsaPrivateSeed(algorithm, seed); // marker: cs-mldsa
    }
}
