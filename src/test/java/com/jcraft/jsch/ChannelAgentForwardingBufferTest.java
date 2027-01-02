package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ChannelAgentForwardingBufferTest {

  private static final int CHUNK = 16 * 1024;
  private static final byte UNKNOWN_TYPE = 99;

  private ChannelAgentForwarding channel;
  private int replies;

  @BeforeEach
  void setUp() throws Exception {
    channel = new ChannelAgentForwarding();
    channel.setRemotePacketSize(CHUNK);
    channel.setSession(new Session(new JSch(), "user", "localhost", 22) {
      @Override
      void write(Packet packet, Channel c, int length) {
        replies++;
      }
    });
  }

  @Test
  void processedMessagesAreDropped() throws Exception {
    byte[] msg = message(CHUNK - 4, CHUNK);
    int size = channel.rbuf.buffer.length;
    for (int i = 0; i < 64; i++) {
      channel.write(msg, 0, msg.length);
    }
    assertEquals(64, replies);
    assertEquals(size, channel.rbuf.buffer.length);
  }

  @Test
  void largestMessageIsAccepted() throws Exception {
    byte[] msg = message(ChannelAgentForwarding.AGENT_MAX_LEN, 4 + 256 * 1024);
    for (int i = 0; i < msg.length; i += CHUNK) {
      channel.write(msg, i, Math.min(CHUNK, msg.length - i));
    }
    assertEquals(1, replies);
  }

  @Test
  void oversizedMessageIsRejected() {
    byte[] msg = message(Integer.MAX_VALUE, 2 * 256 * 1024);
    assertThrows(IOException.class, () -> {
      for (int i = 0; i < msg.length; i += CHUNK) {
        channel.write(msg, i, CHUNK);
      }
    });
    assertEquals(0, replies);
    assertTrue(channel.rbuf.buffer.length <= 4 + 256 * 1024);
  }

  @Test
  void emptyMessageIsRejected() throws Exception {
    byte[] msg = message(1, 5);
    channel.write(msg, 0, msg.length);
    assertEquals(1, replies);
    assertThrows(IOException.class, () -> channel.write(new byte[4], 0, 4));
    assertEquals(1, replies);
  }

  @Test
  void splitHeaderIsAccepted() throws Exception {
    byte[] msg = message(1, 5);
    for (int n = 0; n < 2; n++) {
      for (int i = 0; i < msg.length; i++) {
        channel.write(msg, i, 1);
      }
    }
    assertEquals(2, replies);
  }

  private static byte[] message(int declaredLength, int size) {
    return ByteBuffer.allocate(size).putInt(declaredLength).put(UNKNOWN_TYPE).array();
  }
}
