using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

public class JwtAndLegacy {
    public void Keys() {
        new RSACryptoServiceProvider(4096); // marker: cs-rsa-csp
        RSA.Create(); // marker: cs-rsa-default
        ECDsa.Create(ECCurve.NamedCurves.nistP384); // marker: cs-ecdsa-p384
        new ECDiffieHellmanCng(); // marker: cs-ecdh-cng
        DSA.Create(); // marker: cs-dsa
        DES.Create(); // marker: cs-des
        MD5.HashData(new byte[0]); // marker: cs-md5-hashdata
        new SHA1Managed(); // marker: cs-sha1-managed
        MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // marker: cs-mlkem
    }

    public object Tokens(SecurityKey key, X509Certificate2 cert) {
        var signing = new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // marker: cs-jwt-rs256
        var ec = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384); // marker: cs-jwt-es384
        var wrap = new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256Gcm); // marker: cs-jwt-oaep
        var pad = RSAEncryptionPadding.OaepSHA256; // marker: cs-rsa-oaep-pad
        var pub = cert.GetECDsaPublicKey(); // marker: cs-ecdsa-cert
        return signing;
    }

    public void Protocols() {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls; // marker: cs-tls10
        var old = SslProtocols.Tls11; // marker: cs-tls11
        var older = SslProtocols.Ssl3; // marker: cs-ssl3
    }
}
