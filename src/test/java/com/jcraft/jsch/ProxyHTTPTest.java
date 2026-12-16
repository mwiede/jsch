package com.jcraft.jsch;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import org.junit.jupiter.api.Test;

public class ProxyHTTPTest {

  @Test
  public void testReadStatus() throws IOException {
    String expected = "HTTP/1.0 Connection Established\r\n";
    InputStream is = new ByteArrayInputStream(expected.getBytes(UTF_8));
    String actual = ProxyHTTP.readStatus(is);
    assertEquals(expected.length() - 2, actual.length());
    assertTrue(expected.startsWith(actual));
  }

  @Test
  public void testReadStatusLong() throws IOException {
    String expected = "HTTP/1.0 ";
    for (int i = 0; i < ProxyHTTP.MAX_STATUS_LEN; i++) {
      expected += "a";
    }
    expected += "\r\n";
    InputStream is = new ByteArrayInputStream(expected.getBytes(UTF_8));
    String actual = ProxyHTTP.readStatus(is);
    assertEquals(ProxyHTTP.MAX_STATUS_LEN, actual.length());
    assertTrue(expected.length() > actual.length());
    assertTrue(expected.startsWith(actual));
  }

  @Test
  public void testReadStatusEmpty() {
    InputStream is = new ByteArrayInputStream(new byte[0]);
    assertThrows(IOException.class, () -> ProxyHTTP.readStatus(is));
  }

  @Test
  public void testConnectWritesConnectRequest() throws Exception {
    try (FakeProxy proxy = new FakeProxy()) {
      new ProxyHTTP("127.0.0.1", proxy.getPort()).connect(null, "ssh.example.com", 2222, 5000);
      assertEquals("CONNECT ssh.example.com:2222 HTTP/1.0\r\n\r\n", proxy.received());
    }
  }

  @Test
  public void testConnectRejectsCrlfInHost() throws Exception {
    String host = "ssh.example.com\r\n\r\nGET http://169.254.169.254/ HTTP/1.1\r\n"
        + "Host: 169.254.169.254\r\n\r\nX-Trailer";
    try (FakeProxy proxy = new FakeProxy()) {
      ProxyHTTP p = new ProxyHTTP("127.0.0.1", proxy.getPort());
      assertThrows(JSchException.class, () -> p.connect(null, host, 22, 5000));
      assertEquals("", proxy.received());
    }
  }

  @Test
  public void testConnectRejectsOtherControlCharactersInHost() {
    for (String host : new String[] {"ssh.example.com\r", "ssh.example.com\n",
        "ssh.example.com\u0000", "ssh.example.com\t", "ssh.example.com HTTP/1.0",
        "ssh.example.com\u007f"}) {
      assertThrows(JSchException.class, () -> ProxyHTTP.checkConnectHost(host));
    }
  }

  @Test
  public void testCheckConnectHostAcceptsOrdinaryHosts() throws Exception {
    ProxyHTTP.checkConnectHost("ssh.example.com");
    ProxyHTTP.checkConnectHost("192.0.2.1");
    ProxyHTTP.checkConnectHost("[2001:db8::1]");
    ProxyHTTP.checkConnectHost("xn--bcher-kva.example");
  }

  /**
   * A proxy that accepts one connection, records everything the client sends it and then reports
   * the tunnel as established.
   */
  private static class FakeProxy implements Closeable {
    private final ServerSocket ss;
    private final ByteArrayOutputStream seen = new ByteArrayOutputStream();
    private final Thread thread;

    FakeProxy() throws IOException {
      ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
      thread = new Thread(this::serve);
      thread.setDaemon(true);
      thread.start();
    }

    private void serve() {
      try (Socket s = ss.accept()) {
        s.setSoTimeout(1000);
        InputStream in = s.getInputStream();
        byte[] b = new byte[4096];
        try {
          int n;
          while ((n = in.read(b)) > 0) {
            seen.write(b, 0, n);
          }
        } catch (SocketTimeoutException e) {
          // the client has stopped writing and is waiting for the status line
        }
        s.getOutputStream().write("HTTP/1.0 200 Connection Established\r\n\r\n".getBytes(UTF_8));
        s.getOutputStream().flush();
      } catch (IOException e) {
        // no client connected, or it went away: received() reports what arrived
      }
    }

    int getPort() {
      return ss.getLocalPort();
    }

    String received() throws IOException, InterruptedException {
      // unblock accept() if the client never reached us
      ss.close();
      thread.join(5000);
      return new String(seen.toByteArray(), UTF_8);
    }

    @Override
    public void close() throws IOException {
      ss.close();
    }
  }
}
