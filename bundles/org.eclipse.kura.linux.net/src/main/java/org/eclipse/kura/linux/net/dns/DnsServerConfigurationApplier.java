/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.dns;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;

/** DNS provider operation for applying a configuration and its desired service state. */
public interface DnsServerConfigurationApplier {

    void applyConfiguration(DnsServerConfigIP4 configuration, boolean enabled) throws KuraException;
}
