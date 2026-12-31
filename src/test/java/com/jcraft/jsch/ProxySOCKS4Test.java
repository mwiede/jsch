package com.jcraft.jsch;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import org.junit.jupiter.api.Test;

public class ProxySOCKS4Test {

  // "\u00fcser": 4 characters, 5 bytes in UTF-8.
  private static final String USER = "\u00fcser";

  // "request granted"
  private static final byte[] SERVER_REPLY = new byte[] {0, 90, 0, 22, 127, 0, 0, 1};

  @Test
  public void testUserIsWrittenInBytes() throws Exception {
    RecordingSocketFactory factory = new RecordingSocketFactory();
    ProxySOCKS4 proxy = new ProxySOCKS4("proxy.example.com", 1080);
    proxy.setUserPasswd(USER, null);
    proxy.connect(factory, "127.0.0.1", 22, 0);

    byte[] request = factory.out.toByteArray();
    assertEquals(4, request[0] & 0xff); // VN
    assertEquals(1, request[1] & 0xff); // CD
    assertEquals(22, ((request[2] & 0xff) << 8) | (request[3] & 0xff)); // DSTPORT
    assertEquals(0, request[request.length - 1]); // NULL terminator
    assertEquals(USER, new String(request, 8, request.length - 9, UTF_8));
  }

  private static final class RecordingSocketFactory implements SocketFactory {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final InputStream in = new ByteArrayInputStream(SERVER_REPLY);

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
