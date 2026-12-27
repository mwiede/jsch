package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import com.jcraft.jsch.annotations.SuppressForbiddenApi;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Tests that Session.write(Packet, Channel, int) sends the data unchanged when it has to split a
 * packet because the remote window is smaller than the data. The session writes to memory with real
 * ciphers and compression and then reads its own packets back.
 */
class SessionSplitPacketTest {

  private static final int DATA_LENGTH = 32000;
  private static final int PACKETS = 10;

  @ParameterizedTest(name = "{0}, {1}, {2}")
  @CsvSource({"aes128-gcm@openssh.com, , none", "aes128-gcm@openssh.com, , zlib",
      "aes256-gcm@openssh.com, , zlib", "chacha20-poly1305@openssh.com, , none",
      "chacha20-poly1305@openssh.com, , zlib", "aes128-ctr, hmac-sha2-256, none",
      "aes128-ctr, hmac-sha2-256, zlib", "aes128-ctr, hmac-sha2-256-etm@openssh.com, zlib",
      "aes128-ctr, hmac-sha2-512, none"})
  @DisplayName("data that does not compress survives a split packet")
  void splitPacketKeepsData(String cipher, String mac, String compression) throws Exception {
    Session session = new Session(new JSch(), null, null, 0);
    Packet.setRandom(newInstance(session, "random", Random.class));
    setUpAlgorithms(session, cipher, mac, compression);
    IO io = new IO();
    set(session, "io", io);
    set(session, "isConnected", true);

    Channel channel = new ChannelSession();
    channel.setSession(session);
    channel.setRecipient(0);
    channel.connected = true;

    java.util.Random random = new java.util.Random(1);
    byte[] data = new byte[DATA_LENGTH];
    for (int i = 0; i < PACKETS; i++) {
      random.nextBytes(data);
      int window = 1 + random.nextInt(DATA_LENGTH - 1);

      ByteArrayOutputStream sent = new ByteArrayOutputStream();
      io.setOutputStream(new ByteArrayOutputStream() {
        @Override
        public void write(byte[] b, int off, int len) {
          sent.write(b, off, len);
          // open the window for the rest as soon as the first part is sent
          if (channel.rwsize == 0) {
            channel.addRemoteWindowSize(DATA_LENGTH - window);
          }
        }
      });
      channel.setRemoteWindowSize(window);
      Packet packet = dataPacket(session, data);
      byte[] buffer = packet.buffer.buffer;
      session.write(packet, channel, DATA_LENGTH);
      // ChannelSftp and Channel keep a reference to the buffer while they send
      assertSame(buffer, packet.buffer.buffer, "buffer replaced for a split at " + window);

      io.setInputStream(new ByteArrayInputStream(sent.toByteArray()));
      assertArrayEquals(Arrays.copyOfRange(data, 0, window), readData(session),
          "first part of packet " + i + " split at " + window);
      assertArrayEquals(Arrays.copyOfRange(data, window, DATA_LENGTH), readData(session),
          "second part of packet " + i + " split at " + window);
    }
  }

  private static Packet dataPacket(Session session, byte[] data) {
    Buffer buf = new Buffer(14 + data.length + session.getBufferMargin());
    Packet packet = new Packet(buf);
    packet.reset();
    buf.putByte((byte) Session.SSH_MSG_CHANNEL_DATA);
    buf.putInt(0);
    buf.putString(data);
    return packet;
  }

  private static byte[] readData(Session session) throws Exception {
    Buffer buf = session.read(new Buffer());
    assertEquals(Session.SSH_MSG_CHANNEL_DATA, buf.getCommand());
    buf.getInt(); // packet length
    buf.getShort(); // padding length and command
    buf.getInt(); // recipient
    return buf.getString();
  }

  private static void setUpAlgorithms(Session session, String cipher, String mac,
      String compression) throws Exception {
    Cipher c2scipher = newInstance(session, cipher, Cipher.class);
    c2scipher.init(Cipher.ENCRYPT_MODE, new byte[64], new byte[16]);
    set(session, "c2scipher", c2scipher);
    set(session, "c2scipher_size", c2scipher.getIVSize());
    Cipher s2ccipher = newInstance(session, cipher, Cipher.class);
    s2ccipher.init(Cipher.DECRYPT_MODE, new byte[64], new byte[16]);
    set(session, "s2ccipher", s2ccipher);
    set(session, "s2ccipher_size", s2ccipher.getIVSize());

    if (mac != null) {
      MAC c2smac = newInstance(session, mac, MAC.class);
      c2smac.init(new byte[64]);
      set(session, "c2smac", c2smac);
      MAC s2cmac = newInstance(session, mac, MAC.class);
      s2cmac.init(new byte[64]);
      set(session, "s2cmac", s2cmac);
      set(session, "s2cmac_result1", new byte[s2cmac.getBlockSize()]);
      set(session, "s2cmac_result2", new byte[s2cmac.getBlockSize()]);
    }

    if (!compression.equals("none")) {
      Compression deflater = newInstance(session, compression, Compression.class);
      deflater.init(Compression.DEFLATER, 6, session);
      set(session, "deflater", deflater);
      Compression inflater = newInstance(session, compression, Compression.class);
      inflater.init(Compression.INFLATER, 0, session);
      set(session, "inflater", inflater);
    }
  }

  private static <T> T newInstance(Session session, String algorithm, Class<T> type)
      throws Exception {
    return Class.forName(session.getConfig(algorithm)).asSubclass(type).getDeclaredConstructor()
        .newInstance();
  }

  @SuppressForbiddenApi("jdk-reflection")
  private static void set(Session session, String name, Object value) throws Exception {
    Field field = Session.class.getDeclaredField(name);
    field.setAccessible(true);
    field.set(session, value);
  }
}
