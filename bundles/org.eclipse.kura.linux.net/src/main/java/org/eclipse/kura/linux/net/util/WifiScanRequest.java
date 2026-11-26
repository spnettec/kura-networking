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

import org.eclipse.kura.KuraException;

/** Requests a scan of one Wi-Fi interface through its network manager. */
@FunctionalInterface
public interface WifiScanRequest {

    /** Returns false if the named Wi-Fi device is absent. A pending request can use the existing cache. */
    boolean refresh(String interfaceName) throws KuraException;
}
