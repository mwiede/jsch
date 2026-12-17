package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

public class ChannelSftpTest {

  @Test
  public void readFullyReadsAcrossShortReads() throws IOException {
    byte[] data = "0123456789".getBytes(StandardCharsets.UTF_8);
    InputStream in = new ByteArrayInputStream(data) {
      @Override
      public synchronized int read(byte[] b, int off, int len) {
        return super.read(b, off, Math.min(len, 3));
      }
    };
    byte[] buf = new byte[10];
    ChannelSftp.readFully(in, buf, 0, buf.length);
    assertArrayEquals(data, buf);
  }

  @Test
  public void readFullyThrowsWhenStreamEndsEarly() {
    // A truncated SSH_FXP_DATA reply: the header promised 10 bytes, only 4 arrive.
    InputStream in = new ByteArrayInputStream("0123".getBytes(StandardCharsets.UTF_8));
    byte[] buf = new byte[10];
    assertThrows(IOException.class, () -> ChannelSftp.readFully(in, buf, 0, buf.length));
  }

  @Test
  public void readFullyThrowsWhenStreamReturnsZero() {
    InputStream in = new InputStream() {
      @Override
      public int read() {
        return 0;
      }

      @Override
      public int read(byte[] b, int off, int len) {
        return 0;
      }
    };
    byte[] buf = new byte[4];
    assertThrows(IOException.class, () -> ChannelSftp.readFully(in, buf, 0, buf.length));
  }
}
