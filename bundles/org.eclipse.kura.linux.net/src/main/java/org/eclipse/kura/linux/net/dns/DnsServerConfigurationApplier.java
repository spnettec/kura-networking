/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.dns;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;

/** DNS provider operation for applying a configuration and its desired service state. */
public interface DnsServerConfigurationApplier {

    void applyConfiguration(DnsServerConfigIP4 configuration, boolean enabled) throws KuraException;

    default boolean supportsLanListener() {
        return false;
    }

    default void applyLanConfiguration(DnsServerConfigIP4 configuration, boolean enabled) throws KuraException {
        applyConfiguration(configuration, enabled);
    }

    default boolean supportsDualStackLan() {
        return false;
    }

    default boolean supportsScopedResolvers() {
        return false;
    }

    default boolean hasUnresolvedWrite() {
        return false;
    }

    /** Finish delivery of a previously observed successful response, if any. */
    default void confirmPendingDelivery() throws KuraException {
        // Providers without a delivery protocol have nothing to confirm.
    }

    /** Recover a previously published model after the provider starts, if it still matches the live service. */
    default boolean restoreDualStackLanConfiguration(DualStackDnsConfiguration desired) throws KuraException {
        return false;
    }

    default DualStackDnsConfiguration getDualStackLanConfiguration() {
        return null;
    }

    default void applyDualStackLanConfiguration(DualStackDnsConfiguration configuration) throws KuraException {
        throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired dual-stack BIND LAN listener");
    }
}
