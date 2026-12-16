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
package org.apache.tomcat.util.net.openssl;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.TrustManager;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.SSL;
import org.apache.tomcat.util.net.SSLContext;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.SSLUtil;
import org.apache.tomcat.util.net.TesterSupport;

public class TestOpenSSLEngine extends TomcatBaseTest {

    private static final int BUFFER_SIZE = 64 * 1024;
    private static final int MAX_HANDSHAKE_ROUNDS = 50;

    /*
     * CVE-2021-41079. If OpenSSL reports plain text bytes as available
     * (SSL_pending() > 0) but SSL_read() then returns no bytes, unwrap() must
     * not spin forever. The test uses a real server side OpenSSLEngine and puts
     * the native connection into that state: an application data record is
     * buffered (and reported as pending) by OpenSSL while SSL_read() no longer
     * returns any data because the connection is flagged as shut down.
     */
    @Test
    public void testUnwrapPendingBytesNotReadable() throws Exception {
        Assume.assumeTrue("OpenSSL (tomcat-native) is required for this test",
                TesterSupport.isOpensslAvailable());

        // Initialises APR and OpenSSL (the AprLifecycleListener) on all
        // connectors
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, OpenSSLImplementation.class.getName(), true);
        tomcat.start();

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_CERT_PEM).getAbsolutePath());
        certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_KEY_PEM).getAbsolutePath());

        SSLUtil sslUtil = new OpenSSLImplementation().getSSLUtil(certificate);
        sslHostConfig.setEnabledProtocols(sslUtil.getEnabledProtocols());
        sslHostConfig.setEnabledCiphers(sslUtil.getEnabledCiphers());
        SSLContext sslContext = sslUtil.createSSLContext(null);
        sslContext.init(sslUtil.getKeyManagers(), sslUtil.getTrustManagers(), null);
        Assert.assertNotNull("OpenSSL context failed to initialise", sslHostConfig.getOpenSslContext());

        boolean unwrapHung = false;
        OpenSSLEngine server = (OpenSSLEngine) sslContext.createSSLEngine();
        try {
            javax.net.ssl.SSLContext clientContext = javax.net.ssl.SSLContext.getInstance("TLS");
            clientContext.init(null, new TrustManager[] { new TesterSupport.TrustAllCerts() }, null);
            SSLEngine client = clientContext.createSSLEngine("localhost", 443);
            client.setUseClientMode(true);
            client.setEnabledProtocols(new String[] { "TLSv1.2" });

            doHandshake(client, server);

            // Client sends a single application data record
            byte[] data = new byte[64];
            Arrays.fill(data, (byte) 'x');
            ByteBuffer clientToServer = ByteBuffer.allocate(BUFFER_SIZE);
            SSLEngineResult result = client.wrap(ByteBuffer.wrap(data), clientToServer);
            Assert.assertEquals(SSLEngineResult.Status.OK, result.getStatus());
            Assert.assertEquals(data.length, result.bytesConsumed());
            clientToServer.flip();

            // Too small destination: OpenSSL decrypts and buffers the record
            // but none of it is read
            result = server.unwrap(clientToServer, ByteBuffer.allocate(1));
            Assert.assertEquals(SSLEngineResult.Status.BUFFER_OVERFLOW, result.getStatus());
            Assert.assertFalse(clientToServer.hasRemaining());

            // From now on SSL_read() returns 0 whereas SSL_pending() still
            // reports the buffered plain text
            final long ssl = getNativeSsl(server);
            SSL.setShutdown(ssl, SSL.SSL_RECEIVED_SHUTDOWN);
            Assert.assertTrue("Expected plain text bytes pending in OpenSSL",
                    SSL.pendingReadableBytesInSSL(ssl) > 0);

            final OpenSSLEngine engine = server;
            ExecutorService executor = Executors.newSingleThreadExecutor(new DaemonThreadFactory());
            try {
                Future<SSLEngineResult> future = executor.submit(new Callable<SSLEngineResult>() {
                    @Override
                    public SSLEngineResult call() throws Exception {
                        return engine.unwrap(ByteBuffer.allocate(0), ByteBuffer.allocate(BUFFER_SIZE));
                    }
                });
                try {
                    future.get(10, TimeUnit.SECONDS);
                    Assert.fail("unwrap() should fail when the pending plain text cannot be read");
                } catch (TimeoutException e) {
                    unwrapHung = true;
                    Assert.fail("unwrap() entered an infinite loop (CVE-2021-41079)");
                } catch (ExecutionException e) {
                    Assert.assertTrue("Unexpected failure: " + e.getCause(),
                            e.getCause() instanceof IllegalStateException);
                }
            } finally {
                executor.shutdownNow();
            }
        } finally {
            // A looping unwrap() still holds the engine (and the native SSL)
            if (!unwrapHung) {
                server.shutdown();
                sslContext.destroy();
            }
        }
    }


    private static void doHandshake(SSLEngine client, SSLEngine server) throws Exception {
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer clientToServer = ByteBuffer.allocate(BUFFER_SIZE);
        ByteBuffer serverToClient = ByteBuffer.allocate(BUFFER_SIZE);
        ByteBuffer clientApp = ByteBuffer.allocate(BUFFER_SIZE);
        ByteBuffer serverApp = ByteBuffer.allocate(BUFFER_SIZE);

        client.beginHandshake();
        server.beginHandshake();

        for (int i = 0; i < MAX_HANDSHAKE_ROUNDS; i++) {
            if (client.getHandshakeStatus() == HandshakeStatus.NOT_HANDSHAKING &&
                    server.getHandshakeStatus() == HandshakeStatus.NOT_HANDSHAKING) {
                return;
            }
            client.wrap(empty, clientToServer);
            runDelegatedTasks(client);
            server.wrap(empty, serverToClient);
            runDelegatedTasks(server);

            clientToServer.flip();
            serverToClient.flip();
            client.unwrap(serverToClient, clientApp);
            runDelegatedTasks(client);
            server.unwrap(clientToServer, serverApp);
            runDelegatedTasks(server);
            clientToServer.compact();
            serverToClient.compact();
        }
        Assert.fail("TLS handshake did not complete");
    }


    private static void runDelegatedTasks(SSLEngine engine) {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
    }


    private static long getNativeSsl(OpenSSLEngine engine) throws Exception {
        Field f = OpenSSLEngine.class.getDeclaredField("ssl");
        f.setAccessible(true);
        return f.getLong(engine);
    }


    private static class DaemonThreadFactory implements ThreadFactory {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "TestOpenSSLEngine-unwrap");
            t.setDaemon(true);
            return t;
        }
    }
}
