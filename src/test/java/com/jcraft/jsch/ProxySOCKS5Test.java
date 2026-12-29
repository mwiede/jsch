package com.jcraft.jsch;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import org.junit.jupiter.api.Test;

public class ProxySOCKS5Test {

  // "\u00fcser" and "p\u00e4ssw\u00f6rd": 4 and 8 characters, 5 and 10 bytes in UTF-8.
  private static final String USER = "\u00fcser";
  private static final String PASSWD = "p\u00e4ssw\u00f6rd";

  // A method selection reply naming USERNAME/PASSWORD, a successful subnegotiation reply, and a
  // successful CONNECT reply carrying an IPv4 BND.ADDR.
  private static final byte[] SERVER_REPLIES =
      new byte[] {5, 2, 1, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 22};

  @Test
  public void testUserPasswdAndHostAreLengthPrefixedInBytes() throws Exception {
    RecordingSocketFactory factory = new RecordingSocketFactory();
    ProxySOCKS5 proxy = new ProxySOCKS5("proxy.example.com", 1080);
    proxy.setUserPasswd(USER, PASSWD);
    proxy.connect(factory, "example.com", 22, 0);

    Reader request = new Reader(factory.out.toByteArray());
    assertEquals(5, request.read()); // VER
    request.skip(request.read()); // NMETHODS and METHODS
    assertEquals(1, request.read()); // subnegotiation VER
    assertEquals(USER, request.readString());
    assertEquals(PASSWD, request.readString());
    assertEquals(5, request.read()); // VER
    assertEquals(1, request.read()); // CONNECT
    assertEquals(0, request.read()); // RSV
    assertEquals(3, request.read()); // DOMAINNAME
    assertEquals("example.com", request.readString());
    assertEquals(22, (request.read() << 8) | request.read());
  }

  @Test
  public void testTooLongHost() {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 64; i++) {
      sb.append("abcd.");
    }
    String host = sb.toString();
    assertEquals(320, host.length());

    ProxySOCKS5 proxy = new ProxySOCKS5("proxy.example.com", 1080);
    proxy.setUserPasswd("user", "passwd");
    JSchException e = assertThrows(JSchProxyException.class,
        () -> proxy.connect(new RecordingSocketFactory(), host, 22, 0));
    assertTrue(e.getMessage().contains("host name is too long: 320 bytes"), e.getMessage());
  }

  @Test
  public void testTooLongPasswd() {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 256; i++) {
      sb.append('x');
    }

    ProxySOCKS5 proxy = new ProxySOCKS5("proxy.example.com", 1080);
    proxy.setUserPasswd("user", sb.toString());
    JSchException e = assertThrows(JSchProxyException.class,
        () -> proxy.connect(new RecordingSocketFactory(), "example.com", 22, 0));
    assertTrue(e.getMessage().contains("password is too long: 256 bytes"), e.getMessage());
  }

  private static final class Reader {
    private final byte[] buf;
    private int index;

    Reader(byte[] buf) {
      this.buf = buf;
    }

    int read() {
      return buf[index++] & 0xff;
    }

    void skip(int len) {
      index += len;
    }

    String readString() {
      int len = read();
      String s = new String(buf, index, len, UTF_8);
      index += len;
      return s;
    }
  }

  private static final class RecordingSocketFactory implements SocketFactory {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final InputStream in = new ByteArrayInputStream(SERVER_REPLIES);

    @Override
    public Socket createSocket(String host, int port) {
      return new Socket() {
        @Override
        public void setTcpNoDelay(boolean on) {}

        @Override
        public synchronized void setSoTimeout(int timeout) {}

        @Override
        public synchronized void close() {}
      };
    }

    @Override
    public InputStream getInputStream(Socket socket) {
      return in;
    }

    @Override
    public OutputStream getOutputStream(Socket socket) {
      return out;
    }
  }
}
