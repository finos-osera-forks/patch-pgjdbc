/*
 * Copyright (c) 2021, PostgreSQL Global Development Group
 * See the LICENSE file in the project root for more information.
 */

package org.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.postgresql.Driver;
import org.postgresql.util.PSQLState;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Checks the scramMaxIterations limit against a local fake backend that answers the startup
 * packet with SCRAM-SHA-256 and a server-first-message carrying a chosen iteration count. The
 * fake backend records whether the driver went on to send its client-final-message.
 */
class ScramMaxIterationsTest {

  private static final String MECHANISM = "SCRAM-SHA-256";

  /**
   * Runs one connection attempt and returns whether the client-final-message was sent.
   */
  private static boolean connect(int serverIterations, String scramMaxIterations,
      String expectedState, String... expectedInMessage) throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      Future<Boolean> backend = executor.submit(() -> fakeBackend(serverSocket, serverIterations));

      Properties props = new Properties();
      props.setProperty("user", "scramuser");
      props.setProperty("password", "scrampassword");
      props.setProperty("sslmode", "disable");
      props.setProperty("gssEncMode", "disable");
      props.setProperty("connectTimeout", "10");
      props.setProperty("socketTimeout", "20");
      if (scramMaxIterations != null) {
        props.setProperty("scramMaxIterations", scramMaxIterations);
      }
      String url = "jdbc:postgresql://" + serverSocket.getInetAddress().getHostAddress() + ":"
          + serverSocket.getLocalPort() + "/test";

      SQLException e = assertThrows(SQLException.class, () -> new Driver().connect(url, props));
      assertEquals(expectedState, e.getSQLState(), () -> "SQLState, message: " + e.getMessage());
      for (String part : expectedInMessage) {
        assertTrue(e.getMessage().contains(part),
            () -> "expected \"" + part + "\" in: " + e.getMessage());
      }
      return backend.get(30, TimeUnit.SECONDS);
    } finally {
      executor.shutdownNow();
    }
  }

  private static boolean fakeBackend(ServerSocket serverSocket, int iterations)
      throws IOException {
    try (Socket socket = serverSocket.accept()) {
      socket.setSoTimeout(20000);
      DataInputStream in = new DataInputStream(socket.getInputStream());
      DataOutputStream out = new DataOutputStream(socket.getOutputStream());

      // StartupMessage: Int32 length, then the rest of the packet
      int startupLength = in.readInt();
      in.readFully(new byte[startupLength - 4]);

      // AuthenticationSASL with one mechanism
      ByteArrayOutputStream sasl = new ByteArrayOutputStream();
      sasl.write(MECHANISM.getBytes(StandardCharsets.UTF_8));
      sasl.write(0);
      sasl.write(0);
      sendAuth(out, 10, sasl.toByteArray());

      // SASLInitialResponse: mechanism name, Int32 length, client-first-message
      byte[] initial;
      try {
        initial = readMessage(in, 'p');
      } catch (IOException e) {
        // the driver refused before starting the SCRAM exchange
        return false;
      }
      int nameEnd = 0;
      while (initial[nameEnd] != 0) {
        nameEnd++;
      }
      String clientFirst = new String(initial, nameEnd + 5, initial.length - nameEnd - 5,
          StandardCharsets.UTF_8);
      String clientNonce = clientFirst.substring(clientFirst.indexOf("r=") + 2);

      String serverFirst = "r=" + clientNonce + "fakeServerNonce"
          + ",s=" + Base64.getEncoder().encodeToString(new byte[16])
          + ",i=" + iterations;
      sendAuth(out, 11, serverFirst.getBytes(StandardCharsets.UTF_8));

      // Either the client-final-message arrives, or the driver closes the connection
      int type;
      try {
        type = in.read();
      } catch (SocketTimeoutException | java.net.SocketException e) {
        return false;
      }
      if (type != 'p') {
        return false;
      }
      in.readFully(new byte[in.readInt() - 4]);
      sendError(out);
      return true;
    }
  }

  private static byte[] readMessage(DataInputStream in, char expectedType) throws IOException {
    int type = in.read();
    if (type == -1) {
      throw new EOFException("connection closed while waiting for '" + expectedType + "'");
    }
    assertEquals(expectedType, (char) type);
    byte[] body = new byte[in.readInt() - 4];
    in.readFully(body);
    return body;
  }

  private static void sendAuth(DataOutputStream out, int code, byte[] payload)
      throws IOException {
    out.writeByte('R');
    out.writeInt(4 + 4 + payload.length);
    out.writeInt(code);
    out.write(payload);
    out.flush();
  }

  private static void sendError(DataOutputStream out) throws IOException {
    ByteArrayOutputStream fields = new ByteArrayOutputStream();
    writeField(fields, 'S', "FATAL");
    writeField(fields, 'V', "FATAL");
    writeField(fields, 'C', "28P01");
    writeField(fields, 'M', "password authentication failed for user \"scramuser\"");
    fields.write(0);
    byte[] body = fields.toByteArray();
    out.writeByte('E');
    out.writeInt(4 + body.length);
    out.write(body);
    out.flush();
  }

  private static void writeField(ByteArrayOutputStream out, char code, String value) {
    out.write(code);
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    out.write(bytes, 0, bytes.length);
    out.write(0);
  }

  @Test
  void rejectsIterationCountAboveDefaultCap() throws Exception {
    boolean clientFinalSent = connect(100_001, null,
        PSQLState.CONNECTION_REJECTED.getState(), "scramMaxIterations");
    assertFalse(clientFinalSent, "driver must not run PBKDF2 and answer above the default cap");
  }

  @Test
  void rejectsIterationCountAboveCustomCap() throws Exception {
    boolean clientFinalSent = connect(4097, "4096",
        PSQLState.CONNECTION_REJECTED.getState(), "scramMaxIterations");
    assertFalse(clientFinalSent, "driver must not run PBKDF2 and answer above a custom cap");
  }

  @Test
  void acceptsIterationCountAtCustomCap() throws Exception {
    boolean clientFinalSent = connect(4096, "4096", PSQLState.INVALID_PASSWORD.getState());
    assertTrue(clientFinalSent, "driver should answer when the count is within the cap");
  }

  @Test
  void zeroDisablesTheCheck() throws Exception {
    boolean clientFinalSent = connect(100_001, "0", PSQLState.INVALID_PASSWORD.getState());
    assertTrue(clientFinalSent, "scramMaxIterations=0 should disable the check");
  }

  @Test
  void rejectsNegativeCap() throws Exception {
    boolean clientFinalSent = connect(4096, "-1",
        PSQLState.INVALID_PARAMETER_VALUE.getState(), "scramMaxIterations");
    assertFalse(clientFinalSent, "a negative scramMaxIterations must be refused");
  }
}
