package com.jcraft.jsch;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

public class ProxySOCKS5Test {

  private static void fill(InputStream in, byte[] buf, int len) throws IOException {
    int off = 0;
    while (off < len) {
      int n = in.read(buf, off, len - off);
      if (n < 0) {
        throw new IOException("unexpected end of stream");
      }
      off += n;
    }
  }

  /**
   * RFC 1929 describes the ULEN/PLEN fields as octet counts of the UNAME/PASSWD fields. A
   * credential containing a multi-byte character must therefore be advertised with its UTF-8
   * encoded length and copied in full.
   */
  @Test
  public void testUserPasswdEncodedByteLengths() throws Exception {
    // "jörg" has String.length() == 4 but encodes to 5 UTF-8 bytes; "passwörd" 8 vs 9.
    String user = "jörg";
    String passwd = "passwörd";
    byte[] userBytes = user.getBytes(UTF_8);
    byte[] passwdBytes = passwd.getBytes(UTF_8);
    AtomicReference<byte[]> captured = new AtomicReference<>();

    try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      Thread serverThread = new Thread(() -> {
        try (Socket s = server.accept()) {
          InputStream in = s.getInputStream();
          OutputStream out = s.getOutputStream();
          // method selection: VER, NMETHODS, METHODS
          byte[] head = new byte[2];
          fill(in, head, 2);
          fill(in, new byte[head[1] & 0xff], head[1] & 0xff);
          // server picks USERNAME/PASSWORD
          out.write(new byte[] {5, 2});
          // subnegotiation: VER, ULEN, UNAME, PLEN, PASSWD
          byte[] verUlen = new byte[2];
          fill(in, verUlen, 2);
          int ulen = verUlen[1] & 0xff;
          byte[] uname = new byte[ulen];
          fill(in, uname, ulen);
          byte[] plenByte = new byte[1];
          fill(in, plenByte, 1);
          int plen = plenByte[0] & 0xff;
          byte[] pass = new byte[plen];
          fill(in, pass, plen);
          byte[] sub = new byte[2 + ulen + 1 + plen];
          sub[0] = verUlen[0];
          sub[1] = verUlen[1];
          System.arraycopy(uname, 0, sub, 2, ulen);
          sub[2 + ulen] = plenByte[0];
          System.arraycopy(pass, 0, sub, 3 + ulen, plen);
          captured.set(sub);
          // auth success
          out.write(new byte[] {1, 0});
          // CONNECT request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
          byte[] reqHead = new byte[4];
          fill(in, reqHead, 4);
          switch (reqHead[3] & 0xff) {
            case 1:
              fill(in, new byte[6], 6);
              break;
            case 3:
              byte[] lenByte = new byte[1];
              fill(in, lenByte, 1);
              fill(in, new byte[(lenByte[0] & 0xff) + 2], (lenByte[0] & 0xff) + 2);
              break;
            case 4:
              fill(in, new byte[18], 18);
              break;
            default:
              break;
          }
          // success reply
          out.write(new byte[] {5, 0, 0, 1, 10, 0, 0, 1, 0, 22});
        } catch (IOException e) {
          // captured stays null; assertions below will fail
        }
      });
      serverThread.start();

      ProxySOCKS5 proxy = new ProxySOCKS5("127.0.0.1", server.getLocalPort());
      proxy.setUserPasswd(user, passwd);
      proxy.connect(null, "target.example.com", 22, 10000);
      serverThread.join(10000);

      byte[] sub = captured.get();
      assertEquals(1, sub[0] & 0xff, "subnegotiation version");
      int ulen = sub[1] & 0xff;
      assertEquals(userBytes.length, ulen, "ULEN must be the encoded username length");
      assertArrayEquals(userBytes, Arrays.copyOfRange(sub, 2, 2 + ulen),
          "UNAME must be the complete encoded username");
      int plen = sub[2 + ulen] & 0xff;
      assertEquals(passwdBytes.length, plen, "PLEN must be the encoded password length");
      assertArrayEquals(passwdBytes, Arrays.copyOfRange(sub, 3 + ulen, 3 + ulen + plen),
          "PASSWD must be the complete encoded password");
    }
  }
}
