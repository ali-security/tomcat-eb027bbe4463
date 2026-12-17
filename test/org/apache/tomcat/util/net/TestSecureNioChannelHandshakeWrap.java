/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

/**
 * White-box regression test for CVE-2024-38286. A malicious TLS peer can drive
 * the server's {@link SSLEngine} into a state where {@code unwrap()} repeatedly
 * reports {@link HandshakeStatus#NEED_WRAP} while there is still un-flushed
 * outbound handshake data, causing unbounded buffering of handshake wrap data.
 * The fix throttles this: {@link SecureNioChannel} refuses to buffer a second
 * pending handshake wrap and {@link SecureNio2Channel} caps the number of
 * queued handshake wraps.
 */
public class TestSecureNioChannelHandshakeWrap {

    private ServerSocketChannel server;
    private SocketChannel client;
    private SocketChannel accepted;

    @After
    public void tearDown() {
        close(client);
        close(accepted);
        close(server);
    }

    private static void close(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignore) {
                // ignore
            }
        }
    }

    /**
     * The blocking read side of a loopback pair, primed with some bytes so that
     * {@code sc.read(netInBuffer)} in {@link SecureNioChannel#read(ByteBuffer)}
     * returns a positive value and the unwrap loop is entered.
     */
    private SocketChannel loopbackWithData() throws IOException {
        server = ServerSocketChannel.open();
        server.socket().bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        client = SocketChannel.open(new InetSocketAddress(InetAddress.getByName("localhost"),
                server.socket().getLocalPort()));
        accepted = server.accept();
        accepted.configureBlocking(true);
        // Feed some (encrypted-looking) bytes so the read side has data.
        client.write(ByteBuffer.wrap(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}));
        return accepted;
    }

    /**
     * A minimal SSLEngine whose unwrap() always consumes the network input and
     * reports NEED_WRAP with an OK status — the loop condition CVE-2024-38286
     * exploits.
     */
    private static SSLEngine needWrapEngine() {
        return new NeedWrapSSLEngine();
    }

    /**
     * A {@link SecureNioChannel} that always reports un-flushed outbound
     * handshake data so the NEED_WRAP branch takes the "pending" path instead
     * of performing another handshakeWrap().
     */
    private static SecureNioChannel newPendingOutboundChannel() {
        return new SecureNioChannel(null, new SocketBufferHandler(8192, 8192, false),
                new NioSelectorPool(), new NioEndpoint()) {
            @Override
            public int getOutboundRemaining() {
                return 1;
            }
        };
    }

    private static void setField(Object target, Class<?> declaring, String name, Object value)
            throws Exception {
        Field f = declaring.getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }

    private static int getQueueLength(SecureNio2Channel channel) throws Exception {
        Field f = SecureNio2Channel.class.getDeclaredField("handshakeWrapQueueLength");
        f.setAccessible(true);
        return ((AtomicInteger) f.get(channel)).get();
    }

    // ---- SecureNioChannel (NIO) --------------------------------------------

    /**
     * When a second consecutive NEED_WRAP is reported while outbound data is
     * still pending, {@link SecureNioChannel#read(ByteBuffer)} must fail fast
     * rather than buffer more handshake wrap data.
     */
    @Test
    public void testNioReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel();
        SocketChannel sc = loopbackWithData();
        setField(channel, NioChannel.class, "sc", sc);
        setField(channel, SecureNioChannel.class, "sslEngine", needWrapEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First read: a single NEED_WRAP with outbound pending sets the flag.
        channel.read(dst);
        // Prime more data so the second read enters the unwrap loop again.
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        // Second read: NEED_WRAP is reported again while a wrap is still
        // pending, so the throttle must fail fast rather than keep buffering.
        try {
            channel.read(dst);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException e) {
            Assert.assertTrue("Unexpected message: " + e.getMessage(),
                    e.getMessage() != null && e.getMessage().contains("handshake"));
        }
    }

    /**
     * The scattering read must apply the same throttle as the single buffer
     * read.
     */
    @Test
    public void testNioScatteringReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel();
        SocketChannel sc = loopbackWithData();
        setField(channel, NioChannel.class, "sc", sc);
        setField(channel, SecureNioChannel.class, "sslEngine", needWrapEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer[] dsts = new ByteBuffer[] { ByteBuffer.allocate(8192) };
        channel.read(dsts, 0, 1);
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        try {
            channel.read(dsts, 0, 1);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException e) {
            Assert.assertTrue("Unexpected message: " + e.getMessage(),
                    e.getMessage() != null && e.getMessage().contains("handshake"));
        }
    }

    /**
     * The pending flag must be cleared by a successful wrap so that a single
     * NEED_WRAP does not, on its own, trip the guard.
     */
    @Test
    public void testNioSingleNeedWrapDoesNotThrow() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        // Engine reports NEED_WRAP once then OK/FINISHED afterwards.
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine(1));
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First NEED_WRAP should set the pending flag but not throw.
        channel.read(dst);
        Assert.assertTrue(channel.needHandshakeWrap);
    }

    /**
     * A gathering write wraps data and therefore includes any pending
     * handshake data, so it must clear the pending flag.
     */
    @Test
    public void testNioGatheringWriteClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", needWrapEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);
        // Nothing waiting to be flushed to the network
        channel.netOutBuffer.limit(0);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(channel.needHandshakeWrap);

        channel.write(new ByteBuffer[] { ByteBuffer.allocate(16) }, 0, 1);
        Assert.assertFalse("Gathering write must clear the pending handshake wrap flag",
                channel.needHandshakeWrap);

        // A further NEED_WRAP must now be accepted rather than rejected
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(dst);
        Assert.assertTrue(channel.needHandshakeWrap);
    }

    /**
     * Channels are re-used for new connections. The pending flag must not leak
     * from one connection to the next.
     */
    @Test
    public void testNioResetClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newPendingOutboundChannel();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", needWrapEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(channel.needHandshakeWrap);

        channel.reset();
        Assert.assertFalse("reset() must clear the pending handshake wrap flag",
                channel.needHandshakeWrap);

        // Simulate the next connection completing its handshake
        setField(channel, SecureNioChannel.class, "sslEngine", needWrapEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        // Must not fail because of state left over from the previous use
        channel.read(dst);
        Assert.assertTrue(channel.needHandshakeWrap);
    }

    // ---- SecureNio2Channel (NIO2) ------------------------------------------

    private static SecureNio2Channel newNio2Channel() throws Exception {
        SecureNio2Channel channel =
                new SecureNio2Channel(new SocketBufferHandler(8192, 8192, false), new Nio2Endpoint());
        prepareNio2Channel(channel);
        return channel;
    }

    private static void prepareNio2Channel(SecureNio2Channel channel) throws Exception {
        channel.sslEngine = needWrapEngine();
        setField(channel, SecureNio2Channel.class, "handshakeComplete", Boolean.TRUE);
    }

    /**
     * Performs a read where the network data is already present in the
     * channel's network input buffer so no network I/O is required.
     */
    private static Integer nio2Read(SecureNio2Channel channel, ByteBuffer dst) throws Exception {
        channel.netInBuffer.put((byte) 1);
        return channel.read(dst).get();
    }

    /**
     * Repeated NEED_WRAP results from unwrap() with no intervening wrap() must
     * be bounded. Without the fix, the queue of handshake data to be wrapped
     * grows without limit.
     */
    @Test
    public void testNio2ReadRejectsUnboundedHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = newNio2Channel();
        ByteBuffer dst = ByteBuffer.allocate(8192);

        int reads = 0;
        IOException ioe = null;
        while (reads < 1000) {
            reads++;
            try {
                nio2Read(channel, dst);
            } catch (ExecutionException e) {
                Assert.assertTrue("Unexpected cause: " + e.getCause(), e.getCause() instanceof IOException);
                ioe = (IOException) e.getCause();
                break;
            }
        }
        Assert.assertNotNull("Handshake wrap queue was not bounded after " + reads + " reads", ioe);
        Assert.assertTrue("Unexpected message: " + ioe.getMessage(),
                ioe.getMessage() != null && ioe.getMessage().contains("handshake"));
        Assert.assertEquals(101, reads);
    }

    /**
     * Performs an asynchronous read where the network data is already present
     * in the channel's network input buffer so the completion handler is
     * invoked on the calling thread.
     *
     * @return the failure reported to the completion handler, if any
     */
    private static Throwable nio2AsyncRead(SecureNio2Channel channel, ByteBuffer dst,
            boolean scattering) {
        channel.netInBuffer.put((byte) 1);
        final Throwable[] failure = new Throwable[1];
        if (scattering) {
            channel.read(new ByteBuffer[] { dst }, 0, 1, 0, TimeUnit.MILLISECONDS, null,
                    new CompletionHandler<Long, Void>() {
                        @Override
                        public void completed(Long result, Void attachment) {
                            // NO-OP
                        }
                        @Override
                        public void failed(Throwable exc, Void attachment) {
                            failure[0] = exc;
                        }
                    });
        } else {
            channel.read(dst, 0, TimeUnit.MILLISECONDS, null,
                    new CompletionHandler<Integer, Void>() {
                        @Override
                        public void completed(Integer result, Void attachment) {
                            // NO-OP
                        }
                        @Override
                        public void failed(Throwable exc, Void attachment) {
                            failure[0] = exc;
                        }
                    });
        }
        return failure[0];
    }

    private void doTestNio2AsyncReadRejectsUnboundedHandshakeWrapQueue(boolean scattering)
            throws Exception {
        SecureNio2Channel channel = newNio2Channel();
        ByteBuffer dst = ByteBuffer.allocate(8192);

        int reads = 0;
        Throwable failure = null;
        while (reads < 1000 && failure == null) {
            reads++;
            failure = nio2AsyncRead(channel, dst, scattering);
        }
        Assert.assertNotNull("Handshake wrap queue was not bounded after " + reads + " reads", failure);
        Assert.assertTrue("Unexpected failure: " + failure, failure instanceof ExecutionException);
        Throwable cause = failure.getCause();
        Assert.assertTrue("Unexpected cause: " + cause, cause instanceof IOException);
        Assert.assertTrue("Unexpected message: " + cause.getMessage(),
                cause.getMessage() != null && cause.getMessage().contains("handshake"));
        Assert.assertEquals(101, reads);
    }

    @Test
    public void testNio2AsyncReadRejectsUnboundedHandshakeWrapQueue() throws Exception {
        doTestNio2AsyncReadRejectsUnboundedHandshakeWrapQueue(false);
    }

    @Test
    public void testNio2AsyncScatteringReadRejectsUnboundedHandshakeWrapQueue() throws Exception {
        doTestNio2AsyncReadRejectsUnboundedHandshakeWrapQueue(true);
    }

    /**
     * Channels are re-used for new connections. The queue length must not leak
     * from one connection to the next.
     */
    @Test
    public void testNio2ResetClearsHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = newNio2Channel();
        ByteBuffer dst = ByteBuffer.allocate(8192);

        for (int i = 0; i < 100; i++) {
            nio2Read(channel, dst);
        }
        Assert.assertEquals(100, getQueueLength(channel));

        channel.reset(null, null);
        Assert.assertEquals("reset() must clear the handshake wrap queue length", 0, getQueueLength(channel));

        // Simulate the next connection completing its handshake. The previous
        // connection's queue must not count against this one.
        prepareNio2Channel(channel);
        for (int i = 0; i < 100; i++) {
            nio2Read(channel, dst);
        }
        Assert.assertEquals(100, getQueueLength(channel));
    }

    /**
     * The wrap-queue limit must exist and be a sane, bounded value.
     */
    @Test
    public void testNio2HasBoundedWrapQueueLimit() throws Exception {
        Field limit = SecureNio2Channel.class.getDeclaredField("HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT");
        limit.setAccessible(true);
        Assert.assertTrue(Modifier.isStatic(limit.getModifiers()));
        int value = limit.getInt(null);
        Assert.assertTrue("Limit must be positive", value > 0);
        Assert.assertTrue("Limit must be bounded", value <= 1000);

        Field counter = SecureNio2Channel.class.getDeclaredField("handshakeWrapQueueLength");
        Assert.assertEquals(AtomicInteger.class, counter.getType());
    }

    /**
     * {@link SecureNioChannel} must carry the pending-wrap guard field.
     */
    @Test
    public void testNioHasPendingWrapField() throws Exception {
        Field f = SecureNioChannel.class.getDeclaredField("needHandshakeWrap");
        Assert.assertEquals(boolean.class, f.getType());
    }

    /**
     * The new resource strings for the throttle must resolve.
     */
    @Test
    public void testMessagesResolve() {
        org.apache.tomcat.util.res.StringManager sm =
                org.apache.tomcat.util.res.StringManager.getManager(
                        SecureNioChannel.class.getPackage().getName());
        Assert.assertNotNull(sm.getString("channel.nio.ssl.handshakeWrapPending"));
        Assert.assertNotNull(sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong"));
        Assert.assertFalse(sm.getString("channel.nio.ssl.handshakeWrapPending").isEmpty());
        Assert.assertFalse(sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong").isEmpty());
    }

    /**
     * Sanity check that the loopback harness works so a real read is exercised.
     */
    @Test
    public void testHarnessProducesData() throws Exception {
        SocketChannel sc = loopbackWithData();
        ByteBuffer b = ByteBuffer.allocate(16);
        int n = sc.read(b);
        Assert.assertTrue(n > 0);
    }

    /**
     * An SSLEngine stub whose unwrap() drains the source buffer and reports
     * NEED_WRAP for the first {@code needWrapCount} calls (default: always).
     */
    private static class NeedWrapSSLEngine extends SSLEngine {

        private final int needWrapCount;
        private int calls = 0;

        NeedWrapSSLEngine() {
            this(Integer.MAX_VALUE);
        }

        NeedWrapSSLEngine(int needWrapCount) {
            this.needWrapCount = needWrapCount;
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
            // Consume all available network input so the do/while loop keeps
            // iterating without a BUFFER_UNDERFLOW break on the first pass.
            int consumed = src.remaining();
            src.position(src.limit());
            HandshakeStatus hs = (++calls <= needWrapCount)
                    ? HandshakeStatus.NEED_WRAP
                    : HandshakeStatus.FINISHED;
            return new SSLEngineResult(Status.OK, hs, consumed, 0);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
            return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
        }

        @Override
        public javax.net.ssl.SSLSession getSession() {
            return null;
        }

        // ---- unused abstract methods ----
        @Override
        public void beginHandshake() {
        }

        @Override
        public void closeInbound() {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return HandshakeStatus.NEED_WRAP;
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }
}
