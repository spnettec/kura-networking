/*******************************************************************************
 * Copyright (c) 2011, 2020 Eurotech and/or its affiliates and others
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

package org.eclipse.kura.linux.net.util;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Collection;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.KuraIOException;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.wifi.WifiOptions;

public abstract class ScanTool {

    public static IScanTool get(String ifaceName, CommandExecutorService executorService) throws KuraException {
        return select(ifaceName, executorService, false);
    }

    public static IScanTool getCachedReader(String ifaceName, CommandExecutorService executorService) {
        return select(ifaceName, executorService, true);
    }

    private static IScanTool select(String ifaceName, CommandExecutorService executorService, boolean cached) {
        WifiOptions options = new WifiOptions(executorService);
        Collection<String> drivers = cached ? options.probeSupportedOptions(ifaceName) : options.getSupportedOptions(ifaceName);
        if (drivers.contains(WifiOptions.WIFI_MANAGED_DRIVER_NL80211)) {
            IwScanTool tool = new IwScanTool(ifaceName, executorService);
            return cached ? tool::readCached : tool;
        }
        if (drivers.contains(WifiOptions.WIFI_MANAGED_DRIVER_WEXT)) {
            IwlistScanTool tool = new IwlistScanTool(ifaceName, executorService);
            return cached ? tool::readCached : tool;
        }
        return null;
    }

    static InputStream readOutput(String[] args, int timeout, CommandExecutorService executor) throws KuraException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        Command command = new Command(args);
        command.setOutputStream(output);
        command.setTimeout(timeout);
        var result = executor.execute(command);
        if (result.isTimedout() || !result.getExitStatus().isSuccessful()) {
            throw new KuraIOException("Failed to read Wi-Fi scan cache using " + args[0]);
        }
        return new ByteArrayInputStream(output.toByteArray());
    }
}
