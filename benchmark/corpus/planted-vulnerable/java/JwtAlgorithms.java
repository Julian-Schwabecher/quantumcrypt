public class JwtAlgorithms {
    public Object rsa(Object pub, Object priv) {
        return Algorithm.RSA256(pub, priv); // marker: java-rsa256
    }

    public Object built(Object provider) {
        return new RSAAlgorithm("RS256", "SHA256withRSA", provider); // marker: java-rsa-ctor
    }
}
