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
package org.apache.catalina.ssi;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/*
 * The output of the SSI printenv command includes values (e.g. HTTP request
 * headers) that are provided by the user so it must be encoded to prevent
 * cross-site scripting.
 */
public class TestSSIPrintenv {

    private static final String XSS = "<script>alert('xss')</script>";
    private static final String XSS_ENCODED =
            "&lt;script&gt;alert(&#39;xss&#39;)&lt;&#47;script&gt;";


    @Test
    public void testValueIsEncoded() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        resolver.setVariableValue("HTTP_X_TEST", XSS);

        String output = printenv(resolver);

        Assert.assertFalse(output, output.contains("<script>"));
        Assert.assertTrue(output, output.contains("HTTP_X_TEST=" + XSS_ENCODED + "\n"));
    }


    @Test
    public void testNameIsEncoded() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        resolver.setVariableValue(XSS, "value");

        String output = printenv(resolver);

        Assert.assertFalse(output, output.contains("<script>"));
        Assert.assertTrue(output, output.contains(XSS_ENCODED + "=value\n"));
    }


    @Test
    public void testPlainValueIsUnchanged() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        resolver.setVariableValue("PLAIN", "abc 123");

        String output = printenv(resolver);

        Assert.assertTrue(output, output.contains("PLAIN=abc 123\n"));
    }


    private static String printenv(SSIExternalResolver resolver) {
        SSIMediator mediator = new SSIMediator(resolver, System.currentTimeMillis());
        StringWriter sw = new StringWriter();
        PrintWriter writer = new PrintWriter(sw);
        new SSIPrintenv().process(mediator, "printenv", new String[0], new String[0], writer);
        writer.flush();
        return sw.toString();
    }


    private static class TesterSSIExternalResolver implements SSIExternalResolver {

        private final Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            variableNames.addAll(variables.keySet());
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            variables.put(name, value);
        }

        @Override
        public Date getCurrentDate() {
            return new Date();
        }

        @Override
        public long getFileSize(String path, boolean virtual) throws IOException {
            return 0;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual) throws IOException {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual) throws IOException {
            return "";
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}
