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
package org.apache.catalina.mbeans;

import java.io.IOException;
import java.net.ServerSocket;
import java.rmi.Remote;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;

import javax.management.remote.JMXConnector;
import javax.management.remote.JMXConnectorFactory;
import javax.management.remote.JMXServiceURL;
import javax.management.remote.rmi.RMIServer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * The RMI registry created by the listener must not allow the entry for the
 * JMX server to be replaced or removed. Otherwise an attacker could bind their
 * own object in place of the JMX server and capture the credentials used to
 * access JMX (CVE-2019-12418). The registry has to ignore such requests
 * whatever the JRE's own access checks for the caller decide (CVE-2019-2684),
 * so the requests are made from the local host where those checks pass.
 */
public class TestJmxRemoteLifecycleListener extends TomcatBaseTest {

    private static final String JMX_NAME = "jmxrmi";


    @Test
    public void testRegistryCannotBeModified() throws Exception {
        int registryPort = getFreePort();
        int serverPort = getFreePort();

        JmxRemoteLifecycleListener listener = new JmxRemoteLifecycleListener();
        listener.setRmiRegistryPortPlatform(registryPort);
        listener.setRmiServerPortPlatform(serverPort);
        listener.setRmiRegistrySSL(false);
        listener.setRmiServerSSL(false);
        listener.setAuthenticate(false);
        listener.setUseLocalPorts(true);

        Tomcat tomcat = getTomcatInstance();
        tomcat.getServer().addLifecycleListener(listener);
        tomcat.start();

        Registry registry = LocateRegistry.getRegistry("localhost", registryPort);
        assertJmxServerRegistered(registry);

        // An attacker tries to replace the JMX server with an object of their
        // choosing (any remote object will do to demonstrate this)
        registry.rebind(JMX_NAME, registry);
        assertJmxServerRegistered(registry);

        // ... or to remove it so it can be bound again
        registry.unbind(JMX_NAME);
        assertJmxServerRegistered(registry);
        registry.bind(JMX_NAME, registry);
        assertJmxServerRegistered(registry);

        // ... or to add other objects
        registry.bind("attacker", registry);
        assertJmxServerRegistered(registry);

        // The JMX server is still reachable via the registry
        JMXServiceURL url = new JMXServiceURL(
                "service:jmx:rmi:///jndi/rmi://localhost:" + registryPort + "/" + JMX_NAME);
        try (JMXConnector connector = JMXConnectorFactory.connect(url)) {
            Assert.assertTrue(
                    connector.getMBeanServerConnection().getMBeanCount().intValue() > 0);
        }
    }


    private static void assertJmxServerRegistered(Registry registry) throws Exception {
        Remote jmxServer = registry.lookup(JMX_NAME);
        Assert.assertTrue(String.valueOf(jmxServer), jmxServer instanceof RMIServer);
        Assert.assertArrayEquals(new String[] { JMX_NAME }, registry.list());
    }


    private static int getFreePort() throws IOException {
        try (ServerSocket serverSocket = new ServerSocket(0)) {
            return serverSocket.getLocalPort();
        }
    }
}
