package com.jcraft.jsch.jce;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.jcraft.jsch.Buffer;
import java.math.BigInteger;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class SignatureECDSA521Test {

  // The public keys were computed so that r = 2^rExponent and s = 2^sExponent + 12345 are a valid
  // signature of the message: Q = (s * R - e * G) / r, where R is a point with x coordinate r.
  static Stream<Arguments> signatures() {
    return Stream.of(
        Arguments.of("r and s of full length", 520, 520,
            "01569f1038a6095cf57b14c6febf8c8fbfd03de6cf425000dbfef96f646e40d540"
                + "283ded5d7bcee5b85f8b3ca292544019bb4bcc58529ecc7461a8cb7fa823d47ab5",
            "018b8c64ae004062a259d3496938ded3e8353d5594c02d4f4fe13a40a3043a6bc0"
                + "225907643250e7c0649844dac7f7ac26fdacfd36437445eba5bf45d4f57c6240e5"),
        Arguments.of("short r, 133 bytes of content", 502, 520,
            "01344005782ccc3fd6e7aa216a29a788321461e591e8dde69ac5ee0d843fa04a23"
                + "f7481897dcc35784f9c9703dde833369be65dd554ef962697c0861606904311e8c",
            "01e591e840ffc97b676369df4a5955b261f9eea37ba1ae20c9f0a9047e2e2ac824"
                + "d0c398f200db72959765112da0ed7833c6b6c6054336d9043fd9bdd1387e4c2250"),
        Arguments.of("short s, 128 bytes of content", 520, 462,
            "016b095fbc1e9f2b3c217b7e1275999e0b3dc3224a08d07ee50b513e442efbf993"
                + "af76f70a786385fe949827371adfa7b021b166fa9aa2ac7ab76ed1e52662ee958c",
            "01fb3ab2d5235ac6c06aa4daf6b682f4725b5dee7cbde5fc89e642ad7aaafd20ce"
                + "afc0f2fc519d0d2b0069aaa2245b5722832af58d1a3d019b3b074b1c7d7584c3cc"),
        Arguments.of("short s, 127 bytes of content", 520, 454,
            "007c98185fe4e6765acb7668f927381a6f9af5d4a67c58d0389ccfd66582267c61"
                + "5b92c4cdea52105060c2b48f34c12e6a4a9666d71238d63911def2deb3c8783ba1",
            "0164857e12d3b8afe3fa4215fc550c5e986680393ce6df38994323b55a41308f98"
                + "d9879d41aec3ded0f6455a5c850f4cdac3e9254dd2f7a08dafe7a01747754a5463"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("signatures")
  void verifyAcceptsEveryLengthOfRAndS(String name, int rExponent, int sExponent, String x,
      String y) throws Exception {
    BigInteger r = BigInteger.ONE.shiftLeft(rExponent);
    BigInteger s = BigInteger.ONE.shiftLeft(sExponent).add(BigInteger.valueOf(12345));

    assertTrue(verify("exchange hash", r, s, x, y));
    assertFalse(verify("another hash", r, s, x, y));
  }

  private static boolean verify(String message, BigInteger r, BigInteger s, String x, String y)
      throws Exception {
    Buffer blob = new Buffer();
    blob.putMPInt(r.toByteArray());
    blob.putMPInt(s.toByteArray());
    byte[] rs = new byte[blob.getLength()];
    blob.getByte(rs);

    Buffer buf = new Buffer();
    buf.putString("ecdsa-sha2-nistp521".getBytes(UTF_8));
    buf.putString(rs);
    byte[] sig = new byte[buf.getLength()];
    buf.getByte(sig);

    SignatureECDSA521 signature = new SignatureECDSA521();
    signature.init();
    signature.setPubKey(new BigInteger(x, 16).toByteArray(), new BigInteger(y, 16).toByteArray());
    signature.update(message.getBytes(UTF_8));
    return signature.verify(sig);
  }
}
