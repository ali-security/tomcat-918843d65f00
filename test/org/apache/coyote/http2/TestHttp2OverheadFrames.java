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
package org.apache.coyote.http2;

import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

/*
 * A client that sends a large number of frames that require processing by the
 * server but that do not result in any requests (SETTINGS, PING, PRIORITY) must
 * have its connection closed with an ENHANCE_YOUR_CALM error rather than be
 * allowed to consume server resources indefinitely.
 */
public class TestHttp2OverheadFrames extends Http2TestBase {

    private static final int ATTACK_FRAME_COUNT = 100;

    private static final byte[] PING_PAYLOAD = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };


    @Test
    public void testSettingsFlood() throws Exception {
        http2Connect();

        for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
            try {
                sendSettings(0, false,
                        new SettingValue(Setting.HEADER_TABLE_SIZE.getId(), 4096));
                parser.readFrame(true);
            } catch (IOException ioe) {
                // Server closed connection before client read the GOAWAY
                return;
            }
            String trace = output.getTrace();
            if ("0-Settings-Ack\n".equals(trace)) {
                output.clearTrace();
            } else {
                assertGoAwayForOverhead(trace);
                return;
            }
        }
        Assert.fail("Connection not closed after [" + ATTACK_FRAME_COUNT + "] SETTINGS frames");
    }


    @Test
    public void testPingFlood() throws Exception {
        http2Connect();

        for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
            try {
                sendPing(0, false, PING_PAYLOAD);
                parser.readFrame(true);
            } catch (IOException ioe) {
                // Server closed connection before client read the GOAWAY
                return;
            }
            String trace = output.getTrace();
            if (trace.startsWith("0-Ping-Ack-")) {
                output.clearTrace();
            } else {
                assertGoAwayForOverhead(trace);
                return;
            }
        }
        Assert.fail("Connection not closed after [" + ATTACK_FRAME_COUNT + "] PING frames");
    }


    @Test
    public void testPriorityFlood() throws Exception {
        http2Connect();

        String trace;
        try {
            // PRIORITY frames do not trigger a response so follow them with a
            // PING to check if the server is still processing frames
            for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
                sendPriority(3 + 2 * i, 0, 15);
            }
            sendPing(0, false, PING_PAYLOAD);

            do {
                parser.readFrame(true);
                trace = output.getTrace();
            } while (!trace.contains("0-Goaway-") && !trace.contains("0-Ping-Ack-"));
        } catch (IOException ioe) {
            // Server closed connection before client read the GOAWAY
            return;
        }
        Assert.assertFalse("Connection was not closed: " + trace, trace.contains("0-Ping-Ack-"));
        assertGoAwayForOverhead(trace);
    }


    /*
     * A client using a small number of these frames must not have the
     * connection closed.
     */
    @Test
    public void testOccasionalOverheadFramesAllowed() throws Exception {
        http2Connect();

        sendSettings(0, false, new SettingValue(Setting.HEADER_TABLE_SIZE.getId(), 4096));
        parser.readFrame(true);
        Assert.assertEquals("0-Settings-Ack\n", output.getTrace());
        output.clearTrace();

        sendPing(0, false, PING_PAYLOAD);
        parser.readFrame(true);
        Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("0-Ping-Ack-"));
        output.clearTrace();

        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
    }


    private void assertGoAwayForOverhead(String trace) {
        Assert.assertTrue(trace, trace.contains("0-Goaway-"));
        String goaway = trace.substring(trace.indexOf("0-Goaway-"));
        Assert.assertTrue(goaway, goaway.matches(
                "(?s)0-Goaway-\\[\\d+\\]-\\[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "\\]-\\[.*"));
    }
}
