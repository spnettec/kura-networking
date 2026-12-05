/*******************************************************************************
 * Copyright (c) 2023 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 *******************************************************************************/
package org.eclipse.kura.nm.configuration.monitor;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dhcp.DhcpServerManager;
import org.eclipse.kura.linux.net.dhcp.ManagedDhcpClient;
import org.eclipse.kura.linux.net.dhcp.ManagedDhcpClient.InterfaceConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DhcpServerMonitor {

    private static final Logger logger = LoggerFactory.getLogger(DhcpServerMonitor.class);

    private final Map<String, Boolean> dhcpServerInterfaceConfiguration;
    private final ManagedDhcpClient managedClient;
    private volatile List<InterfaceConfiguration> managedConfiguration;
    protected DhcpServerManager dhcpServerManager;
    private ScheduledExecutorService worker;
    private ScheduledFuture<?> handle;

    public DhcpServerMonitor(CommandExecutorService commandExecutorService) {
        this.dhcpServerInterfaceConfiguration = new ConcurrentHashMap<>();
        this.managedClient = ManagedDhcpClient.available() ? new ManagedDhcpClient(commandExecutorService) : null;
        if (this.managedClient == null) {
            setDhcpServerManager(new DhcpServerManager(commandExecutorService));
        }
    }

    public boolean usesManagedConfiguration() {
        return this.managedClient != null;
    }

    public void setManagedConfiguration(List<InterfaceConfiguration> configurations) {
        this.managedConfiguration = List.copyOf(configurations);
    }

    protected void setDhcpServerManager(DhcpServerManager dhcpServerManager) {
        this.dhcpServerManager = dhcpServerManager;
    }

    public void start() {
        this.worker = Executors.newSingleThreadScheduledExecutor();
        this.handle = this.worker.scheduleAtFixedRate(this::monitor, 0, 30, TimeUnit.SECONDS);
    }

    public void stop() {
        if (this.handle != null) {
            this.handle.cancel(this.managedClient == null);
        }
        if (this.worker != null) {
            this.worker.shutdown();
        }
    }

    public void putDhcpServerInterfaceConfiguration(String interfaceName, boolean enable) {
        this.dhcpServerInterfaceConfiguration.put(interfaceName, enable);
    }

    public void clear() {
        this.dhcpServerInterfaceConfiguration.clear();
        this.managedConfiguration = null;
    }

    /** Legacy per-interface file writers stay suppressed under Agent ownership; only the managed (typed broker) daemon is restored. */
    private Runnable ownedRefresh;
    /** Under Agent ownership the periodic tick first re-reads the confirmed network configuration. */
    public void setOwnedRefresh(Runnable refresh) {this.ownedRefresh = refresh;}
    public boolean isRunning() {return this.handle != null && !this.handle.isCancelled();}
    /** Reconcile on the monitor thread without waiting for the next tick. */
    public void reconcileSoon() {if (isRunning()) {this.worker.execute(this::monitorLegacy);}}
    private boolean servicesPermitted() {
        return !org.eclipse.kura.nm.NetworkOwnership.isAgentOwned() || this.managedClient != null;
    }
    public void disable(String interfaceName) {if(servicesPermitted()){disableLegacy(interfaceName);}}
    private void disableLegacy(String interfaceName) {
        try {
            if (this.dhcpServerManager.isRunning(interfaceName)) {
                stopDhcpServer(interfaceName);
            }
        } catch (KuraException e) {
            logger.warn("Failed to stop DHCP server for the interface " + interfaceName, e);
        }
    }

    private void monitor() {if(this.ownedRefresh!=null && org.eclipse.kura.nm.NetworkOwnership.isAgentOwned()){this.ownedRefresh.run();} if(servicesPermitted()){monitorLegacy();}}
    private void monitorLegacy() {
        if (this.managedClient != null) {
            List<InterfaceConfiguration> desired = this.managedConfiguration;
            if (desired != null) {
                try {
                    this.managedClient.reconcile(desired);
                } catch (KuraException e) {
                    logger.warn("Failed to reconcile the managed DHCP server", e);
                }
            }
            return;
        }
        this.dhcpServerInterfaceConfiguration.entrySet().forEach(entry -> {
            String interfaceName = entry.getKey();
            boolean enable = entry.getValue();
            try {
                if (enable && !this.dhcpServerManager.isRunning(interfaceName)) {
                    startDhcpServer(interfaceName);
                } else if (!enable && this.dhcpServerManager.isRunning(interfaceName)) {
                    stopDhcpServer(interfaceName);
                }
            } catch (KuraException e) {
                logger.warn("Failed to check DHCP server status for the interface " + interfaceName, e);
            }
        });
    }

    private void startDhcpServer(String interfaceName) {
        logger.debug("Starting DHCP server for {}", interfaceName);
        try {
            this.dhcpServerManager.enable(interfaceName);
        } catch (KuraException e) {
            logger.warn("Failed to start DHCP server for the interface " + interfaceName, e);
        }
        logger.debug("Starting DHCP server for {}. Done.", interfaceName);
    }

    private void stopDhcpServer(String interfaceName) {
        logger.debug("Stopping DHCP server for {}", interfaceName);
        try {
            this.dhcpServerManager.disable(interfaceName);
        } catch (KuraException e) {
            logger.warn("Failed to stop DHCP server for the interface " + interfaceName, e);
        }
        logger.debug("Stopping DHCP server for {}. Done.", interfaceName);
    }

}
