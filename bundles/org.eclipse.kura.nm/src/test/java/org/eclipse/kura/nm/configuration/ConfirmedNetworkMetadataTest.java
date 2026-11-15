/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.nm.configuration;

import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import org.eclipse.kura.configuration.Password;
import org.junit.jupiter.api.Test;

class ConfirmedNetworkMetadataTest {
    @Test void builds_complete_nm_metadata_from_confirmed_values_without_binding_cm_crypto_or_backend_services() throws Exception {
        var service=new NMConfigurationServiceImpl();var properties=new HashMap<String,Object>();
        properties.putAll(Map.of("net.interfaces","eth0,wlan0,modem0,vlan0","net.interface.eth0.type","ETHERNET",
            "net.interface.wlan0.type","WIFI","net.interface.modem0.type","MODEM","net.interface.vlan0.type","VLAN"));
        var password=new Password("encrypted:logical-secret");properties.put("net.interface.wlan0.password",password);
        var result=service.describeConfirmedConfiguration(properties);
        assertEquals("org.eclipse.kura.net.admin.NetworkConfigurationService",result.getPid());assertNotNull(result.getDefinition());
        assertEquals(properties,result.getConfigurationProperties());assertInstanceOf(Password.class,result.getConfigurationProperties().get("net.interface.wlan0.password"));
        result.getConfigurationProperties().put("new-field","x");assertFalse(properties.containsKey("new-field"));
        assertTrue(((org.eclipse.kura.core.configuration.ComponentConfigurationImpl)result).hasLogicalPasswords());
    }
}
