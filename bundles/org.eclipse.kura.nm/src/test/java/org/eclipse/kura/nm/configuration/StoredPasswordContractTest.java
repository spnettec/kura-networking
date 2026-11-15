/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.nm.configuration;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.util.*;
import org.eclipse.kura.configuration.Password;
import org.eclipse.kura.core.configuration.ComponentConfigurationImpl;
import org.eclipse.kura.nm.NetworkProperties;
import org.eclipse.kura.nm.configuration.monitor.DhcpServerMonitor;
import org.eclipse.kura.nm.configuration.monitor.DnsServerMonitor;
import org.eclipse.kura.nm.configuration.writer.FirewallNatConfigWriter;
import org.junit.jupiter.api.Test;

class StoredPasswordContractTest {
    @Test void nmCachedCmStringsAreLabelledStoredAndWrappedWithoutBeingReinterpreted()throws Exception {
        try(var dhcp=mockConstruction(DhcpServerMonitor.class);var dns=mockConstruction(DnsServerMonitor.class);var nat=mockConstruction(FirewallNatConfigWriter.class)) {
            var service=new NMConfigurationServiceImpl();var properties=new HashMap<String,Object>();properties.put("net.interfaces","fixture0");properties.put("net.interface.fixture0.type","WIFI");properties.put("net.interface.fixture0.config.wifi.master.passphrase","stored-master");properties.put("net.interface.fixture0.config.wifi.infra.passphrase","stored-infra");
            var field=NMConfigurationServiceImpl.class.getDeclaredField("networkProperties");field.setAccessible(true);field.set(service,new NetworkProperties(properties));
            var view=(ComponentConfigurationImpl)service.getConfiguration();assertTrue(view.hasPasswordRepresentation());assertFalse(view.hasLogicalPasswords());
            for(String key:List.of("net.interface.fixture0.config.wifi.master.passphrase","net.interface.fixture0.config.wifi.infra.passphrase")){assertInstanceOf(Password.class,view.getConfigurationProperties().get(key));assertEquals(properties.get(key),view.getConfigurationProperties().get(key).toString());assertInstanceOf(String.class,properties.get(key));}
        }
    }
}
