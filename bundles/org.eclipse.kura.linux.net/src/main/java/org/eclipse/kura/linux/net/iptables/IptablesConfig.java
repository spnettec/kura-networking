/*******************************************************************************
 * Copyright (c) 2011, 2023 Eurotech and/or its affiliates and others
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

package org.eclipse.kura.linux.net.iptables;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.KuraIOException;
import org.eclipse.kura.core.net.firewall.FloodingProtectionRules;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.executor.CommandStatus;
import org.eclipse.kura.net.NetProtocol;
import org.eclipse.kura.net.firewall.RuleType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class IptablesConfig extends IptablesConfigConstants {

    private static final Logger logger = LoggerFactory.getLogger(IptablesConfig.class);
    private static final int MODEL_LIMIT = 256 * 1024;
    private final ThreadLocal<Boolean> publishing = new ThreadLocal<>();
    private final Path installedRulesFile;

    private static final class KernelRuleFailure extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        KernelRuleFailure(String message) {
            super(message);
        }
    }

    protected Set<LocalRule> localRules;
    protected Set<PortForwardRule> portForwardRules;
    protected Set<NATRule> autoNatRules;
    protected Set<NATRule> natRules;
    protected boolean allowIcmp;
    protected Set<String> additionalFilterRules;
    protected Set<String> additionalNatRules;
    protected Set<String> additionalMangleRules;
    protected CommandExecutorService executorService;

    public IptablesConfig() {
        this(null, null);
    }

    public IptablesConfig(CommandExecutorService executorService) {
        this(executorService, null);
    }

    IptablesConfig(CommandExecutorService executorService, Path installedRulesFile) {
        this.executorService = executorService;
        this.installedRulesFile = installedRulesFile;
        this.localRules = new LinkedHashSet<>();
        this.portForwardRules = new LinkedHashSet<>();
        this.autoNatRules = new LinkedHashSet<>();
        this.natRules = new LinkedHashSet<>();
        this.additionalFilterRules = new LinkedHashSet<>();
        this.additionalNatRules = new LinkedHashSet<>();
        this.additionalMangleRules = new LinkedHashSet<>();
        this.allowIcmp = true;
    }

    public IptablesConfig(Set<LocalRule> localRules, Set<PortForwardRule> portForwardRules, Set<NATRule> autoNatRules,
            Set<NATRule> natRules, boolean allowIcmp, CommandExecutorService executorService) {
        this.installedRulesFile = null;
        this.localRules = localRules;
        this.portForwardRules = portForwardRules;
        this.autoNatRules = autoNatRules;
        this.natRules = natRules;
        this.allowIcmp = allowIcmp;
        this.additionalFilterRules = new LinkedHashSet<>();
        this.additionalNatRules = new LinkedHashSet<>();
        this.additionalMangleRules = new LinkedHashSet<>();
        this.executorService = executorService;
    }

    public String getFirewallConfigFileName() {
        return this.installedRulesFile == null ? getLegacyRulesFileName() : this.installedRulesFile.toString();
    }

    protected String getLegacyRulesFileName() {
        return FIREWALL_CONFIG_FILE_NAME;
    }

    public String getFirewallConfigTmpFileName() {
        return FIREWALL_TMP_CONFIG_FILE_NAME;
    }

    protected String getIptablesCommand() {
        return IPTABLES_COMMAND;
    }

    protected String[] getAllowIcmp() {
        return ALLOW_ICMP;
    }

    protected String[] getNotAllowIcmp() {
        return DO_NOT_ALLOW_ICMP;
    }

    public Set<LocalRule> getLocalRules() {
        return this.localRules;
    }

    public void setLocalRules(Set<LocalRule> localRules) {
        this.localRules = localRules;
    }

    public Set<PortForwardRule> getPortForwardRules() {
        return this.portForwardRules;
    }

    public void setPortForwardRules(Set<PortForwardRule> portForwardRules) {
        this.portForwardRules = portForwardRules;
    }

    public Set<NATRule> getAutoNatRules() {
        return this.autoNatRules;
    }

    public void setAutoNatRules(Set<NATRule> autoNatRules) {
        this.autoNatRules = autoNatRules;
    }

    public Set<NATRule> getNatRules() {
        return this.natRules;
    }

    public void setNatRules(Set<NATRule> natRules) {
        this.natRules = natRules;
    }

    public void setAllowIcmp(boolean allowIcmp) {
        this.allowIcmp = allowIcmp;
    }

    public boolean allowIcmp() {
        return this.allowIcmp;
    }

    public Set<String> getAdditionalFilterRules() {
        return this.additionalFilterRules;
    }

    public void setAdditionalFilterRules(Set<String> additionalFilterRules) {
        this.additionalFilterRules = additionalFilterRules;
    }

    Set<String> effectiveAdditionalFilterRules() {
        return new LinkedHashSet<>(this.additionalFilterRules);
    }

    public Set<String> getAdditionalNatRules() {
        return this.additionalNatRules;
    }

    public void setAdditionalNatRules(Set<String> additionalNatRules) {
        this.additionalNatRules = additionalNatRules;
    }

    public Set<String> getAdditionalMangleRules() {
        return this.additionalMangleRules;
    }

    public void setAdditionalMangleRules(Set<String> additionalMangleRules) {
        this.additionalMangleRules = additionalMangleRules;
    }

    /*
     * Clears all chains
     */
    public void clearAllChains() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            try (FileOutputStream fos = new FileOutputStream(getFirewallConfigTmpFileName());
                    PrintWriter writer = new PrintWriter(fos)) {
                writer.println(STAR_NAT);
                writer.println(COMMIT);
                writer.println(STAR_FILTER);
                writer.println(COMMIT);
                writer.println(STAR_MANGLE);
                writer.println(COMMIT);

                File configFile = new File(getFirewallConfigTmpFileName());
                if (configFile.exists()) {
                    restore(getFirewallConfigTmpFileName());
                }
            } catch (IOException e) {
                throw new KuraIOException(e, "clear() :: failed to clear all chains");
            }
        }
    }

    /*
     * Apply a minimal configuration
     */
    public void applyBlockPolicy() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            try (FileOutputStream fos = new FileOutputStream(getFirewallConfigTmpFileName());
                    PrintWriter writer = new PrintWriter(fos)) {
                writer.println(STAR_NAT);
                writer.println(COMMIT);
                writer.println(STAR_FILTER);
                writer.println(IptablesConfigConstants.ALLOW_ALL_TRAFFIC_TO_LOOPBACK);
                writer.println(IptablesConfigConstants.ALLOW_ONLY_INCOMING_TO_OUTGOING);
                writer.println(COMMIT);
                writer.println(STAR_MANGLE);
                writer.println(COMMIT);

                File configFile = new File(getFirewallConfigTmpFileName());
                if (configFile.exists()) {
                    restore(getFirewallConfigTmpFileName());
                }
            } catch (IOException e) {
                throw new KuraIOException(e, "applyBlockPolicy() :: failed to clear all chains");
            }
        }
    }

    /*
     * Clears all Kura chains
     */
    public void clearAllKuraChains() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            internalFlush(INPUT_KURA_CHAIN, FILTER);
            internalFlush(OUTPUT_KURA_CHAIN, FILTER);
            internalFlush(FORWARD_KURA_CHAIN, FILTER);
            internalFlush(FORWARD_KURA_PF_CHAIN, FILTER);
            internalFlush(FORWARD_KURA_IPF_CHAIN, FILTER);
            internalFlush(INPUT_KURA_CHAIN, NAT);
            internalFlush(OUTPUT_KURA_CHAIN, NAT);
            internalFlush(PREROUTING_KURA_CHAIN, NAT);
            internalFlush(PREROUTING_KURA_PF_CHAIN, NAT);
            internalFlush(POSTROUTING_KURA_CHAIN, NAT);
            internalFlush(POSTROUTING_KURA_PF_CHAIN, NAT);
            internalFlush(POSTROUTING_KURA_IPF_CHAIN, NAT);
            internalFlush(INPUT_KURA_CHAIN, MANGLE);
            internalFlush(OUTPUT_KURA_CHAIN, MANGLE);
            internalFlush(FORWARD_KURA_CHAIN, MANGLE);
            internalFlush(PREROUTING_KURA_CHAIN, MANGLE);
            internalFlush(POSTROUTING_KURA_CHAIN, MANGLE);
        }
    }

    private void internalFlush(String chain, String table) {
        if (this.executorService == null) {
            return;
        }
        if (!chainExists(chain, table)) {
            // cold start: kura-prefixed chains don't exist yet — restore() will create them.
            logger.debug("Skipping flush of chain {} in table {}: chain does not exist", chain, table);
            return;
        }
        CommandStatus status = execute(getIptablesCommand() + " -F " + chain + " -t " + table);
        if (!status.getExitStatus().isSuccessful()) {
            kernelFailure("Failed to flush rules from chain " + chain + " in table " + table);
        }
    }

    private boolean chainExists(String chain, String table) {
        Command command = new Command((getIptablesCommand() + " -nL " + chain + " -t " + table).split(" "));
        command.setExecuteInAShell(true);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        command.setOutputStream(out);
        command.setErrorStream(err);
        return this.executorService.execute(command).getExitStatus().isSuccessful();
    }

    /*
     * Saves (using iptables-save) the current iptables config into
     * /etc/sysconfig/iptables
     */
    public void save() {
        internalSave(null);
    }

    /*
     * Saves rules from the localRules, portForwardRules, natRules, and autoNatRules
     * into the Kura chains in /etc/sysconfig/iptables
     */
    /** Pure rendering of the same complete writer used by saveKuraChains. */
    public String renderKuraChains() {
        String value = renderRules();
        if (value.getBytes(StandardCharsets.UTF_8).length > MODEL_LIMIT) {
            throw new IllegalStateException("RESOURCE_EXHAUSTED: legacy model ruleset");
        }
        return value;
    }

    private String renderRules() {
        var buffer = new java.io.StringWriter();
        try (var writer = new PrintWriter(buffer)) {
            writeKuraChains(writer);
            writer.flush();
        }
        return buffer.toString();
    }

    private void writeKuraChains(PrintWriter writer) {
        writer.println(STAR_FILTER);
        writer.println(IptablesConfigConstants.INPUT_DROP_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_DROP_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.INPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_KURA_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_KURA_PF_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_KURA_IPF_POLICY);
        writer.println(IptablesConfigConstants.ADD_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_FORWARD_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_FORWARD_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.ADD_FORWARD_KURA_IPF_CHAIN);
        saveFilterTable(writer);
        writer.println(COMMIT);
        writer.println(STAR_NAT);
        writer.println(IptablesConfigConstants.INPUT_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.PREROUTING_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.PREROUTING_KURA_POLICY);
        writer.println(IptablesConfigConstants.PREROUTING_KURA_PF_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_KURA_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_KURA_PF_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_KURA_IPF_POLICY);
        writer.println(IptablesConfigConstants.INPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.ADD_PREROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_PREROUTING_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.ADD_POSTROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_POSTROUTING_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.ADD_POSTROUTING_KURA_IPF_CHAIN);
        writer.println(IptablesConfigConstants.ADD_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN);
        saveNatTable(writer);
        writer.println(COMMIT);
        writer.println(STAR_MANGLE);
        writer.println(IptablesConfigConstants.INPUT_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.PREROUTING_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_ACCEPT_POLICY);
        writer.println(IptablesConfigConstants.PREROUTING_KURA_POLICY);
        writer.println(IptablesConfigConstants.POSTROUTING_KURA_POLICY);
        writer.println(IptablesConfigConstants.INPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.OUTPUT_KURA_POLICY);
        writer.println(IptablesConfigConstants.FORWARD_KURA_POLICY);
        writer.println(IptablesConfigConstants.ADD_PREROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_POSTROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.ADD_FORWARD_KURA_CHAIN);
        saveMangleTable(writer);
        writer.println(COMMIT);
    }

    public void saveKuraChains() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy(); var rules = prepareKuraChains()) {
            rules.publish();
        } catch (IOException e) {
            throw new KuraIOException(e, "Could not save firewall rules to " + getFirewallConfigFileName());
        }
    }

    PreparedFirewallRules prepareKuraChains() throws IOException {
        return PreparedFirewallRules.stage(Path.of(getFirewallConfigFileName()),
                renderRules().getBytes(StandardCharsets.UTF_8));
    }

    void checkCandidate(PreparedFirewallRules rules) throws KuraException {
        checkKernelTables();
        if (this.executorService == null) {
            throw new KuraIOException(COMMAND_EXECUTOR_SERVICE_MESSAGE);
        }
        // The installed extensions parse the staged bytes before the old chains are touched.
        // A successful parse cannot attest the later kernel commit.
        String program = getIptablesCommand() + "-restore";
        var command = new Command(new String[] { program, "--noflush", "--test", rules.stagedPath().toString() });
        var status = this.executorService.execute(command).getExitStatus();
        if (!status.isSuccessful()) {
            throw new KuraIOException(program + " rejected the staged firewall rules (exit " + status.getExitCode() + ")");
        }
    }

    private void checkKernelTables() throws KuraException {
        String managed = System.getenv("KURA_MANAGED_FIREWALL_TABLES");
        if (managed != null) {
            if (!"1".equals(managed)) {
                throw new KuraIOException("Invalid managed firewall reader setting");
            }
            checkManagedTables();
            return;
        }
        if (this.executorService == null) {
            throw new KuraIOException(COMMAND_EXECUTOR_SERVICE_MESSAGE);
        }
        for (String table : List.of(FILTER, NAT, MANGLE)) {
            var command = new Command(new String[] { getIptablesCommand(), "-t", table, "-S" });
            command.setOutputStream(OutputStream.nullOutputStream());
            command.setErrorStream(OutputStream.nullOutputStream());
            var status = this.executorService.execute(command).getExitStatus();
            if (!status.isSuccessful()) {
                throw new KuraIOException("Cannot access the " + getIptablesCommand() + " " + table
                        + " table (exit " + status.getExitCode() + ")");
            }
        }
    }

    private void checkManagedTables() throws KuraException {
        String program = getIptablesCommand();
        byte family = switch (program) {
        case "iptables" -> '4';
        case "ip6tables" -> '6';
        default -> throw new KuraIOException("Unsupported firewall family: " + program);
        };
        try {
            byte status = SystemReaderSocket.query(Path.of("/run/kura-firewall-tables.sock"), family);
            if (status != '1') {
                String table = switch (status) {
                case 'F' -> FILTER;
                case 'N' -> NAT;
                case 'M' -> MANGLE;
                default -> throw new IOException("Invalid firewall reader response");
                };
                throw new KuraIOException("Cannot access the " + program + " " + table + " table");
            }
        } catch (IOException e) {
            throw new KuraIOException(e, "Cannot check " + program + " kernel tables");
        }
    }

    void applyInitialRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy(); var rules = prepareKuraChains()) {
            if (ManagedFirewallPublication.enabled()) {
                new ManagedFirewallPublication(this).initialize(rules);
            } else {
                checkCandidate(rules);
                applyKuraChains(false);
            }
        } catch (IOException e) {
            throw new KuraIOException(e, "Could not stage initial firewall rules for " + getFirewallConfigFileName());
        }
    }

    void applyKuraChains(boolean replace) throws KuraException {
        this.publishing.set(true);
        try {
            if (replace) {
                clearAllKuraChains();
            }
            applyRules();
        } catch (KernelRuleFailure e) {
            throw new KuraIOException(e, "Firewall application did not complete: " + e.getMessage());
        } finally {
            this.publishing.remove();
        }
    }

    private void kernelFailure(String message) {
        if (Boolean.TRUE.equals(this.publishing.get())) {
            throw new KernelRuleFailure(message);
        }
        logger.error(message);
    }

    private void internalSave(String path) {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            CommandStatus status;
            if (this.executorService != null) {
                if (path == null) {
                    path = getFirewallConfigFileName();
                }
                status = execute(getIptablesCommand() + "-save > " + path);
                if (!status.getExitStatus().isSuccessful()) {
                    logger.error("Failed to save rules in {}", path);
                }
            } else {
                logger.error(COMMAND_EXECUTOR_SERVICE_MESSAGE);
                throw new IllegalArgumentException(COMMAND_EXECUTOR_SERVICE_MESSAGE);
            }
        }
    }

    private CommandStatus execute(String commandLine) {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            Command command = new Command(commandLine.split(" "));
            command.setExecuteInAShell(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            command.setErrorStream(err);
            command.setOutputStream(out);
            CommandStatus status = this.executorService.execute(command);
            if (logger.isDebugEnabled()) {
                logger.debug("execute command {} :: exited with code - {}", command, status.getExitStatus().getExitCode());
                logger.debug("execute stderr {}", new String(err.toByteArray(), StandardCharsets.UTF_8));
                logger.debug("execute stdout {}", new String(out.toByteArray(), StandardCharsets.UTF_8));
            }
            return status;
        }
    }

    /*
     * Restores (using iptables-restore) firewall settings from temporary iptables
     * configuration file.
     * Temporary configuration file is deleted upon completion.
     */
    public void restore(String filename) {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            try {
                if (this.executorService != null) {
                    CommandStatus status = execute(getIptablesCommand() + "-restore " + filename);
                    if (!status.getExitStatus().isSuccessful()) {
                        logger.error("Failed to restore rules from {}", filename);
                    }
                } else {
                    logger.error(COMMAND_EXECUTOR_SERVICE_MESSAGE);
                    throw new IllegalArgumentException(COMMAND_EXECUTOR_SERVICE_MESSAGE);
                }
            } finally {
                try {
                    File configFile = new File(filename);
                    if (Files.deleteIfExists(configFile.toPath())) {
                        logger.debug("restore() :: removing the {} file", filename);
                    }
                } catch (IOException e) {
                    logger.error("Cannot delete file {}", filename, e);
                }
            }
        }
    }

    /*
     * Saves current configurations from the localRules, portForwardRules, natRules,
     * and autoNatRules into specified temporary file
     */
    public void save(String filename) {
        internalSave(filename);
    }

    private void saveFilterTable(PrintWriter writer) {
        writer.println(IptablesConfigConstants.ALLOW_ALL_TRAFFIC_TO_LOOPBACK);
        writer.println(IptablesConfigConstants.ALLOW_ONLY_INCOMING_TO_OUTGOING);
        if (this.allowIcmp) {
            for (String sAllowIcmp : getAllowIcmp()) {
                writer.println(sAllowIcmp);
            }
        } else {
            for (String sDoNotAllowIcmp : getNotAllowIcmp()) {
                writer.println(sDoNotAllowIcmp);
            }
        }
        writeLocalRulesToFilterTable(writer);
        writePortForwardRulesToFilterTable(writer);
        writeAutoNatRulesToFilterTable(writer);
        writeNatRulesToFilterTable(writer);
        writeAdditionalRulesToFilterTable(writer);
        writer.println(IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_FORWARD_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_FORWARD_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_FORWARD_KURA_IPF_CHAIN);
    }

    private void writeNatRulesToFilterTable(PrintWriter writer) {
        if (this.natRules != null && !this.natRules.isEmpty()) {
            this.natRules.stream().forEach(natRule -> {
                List<String> filterForwardChainRules = natRule.getFilterForwardChainRule().toStrings();
                if (filterForwardChainRules != null && !filterForwardChainRules.isEmpty()) {
                    filterForwardChainRules.stream()
                            .forEach(filterForwardChainRule -> writeNatRulesInternal(writer, filterForwardChainRule));
                }
            });
        }
    }

    private void writeNatRulesInternal(PrintWriter writer, String filterForwardChainRule) {
        if (writer == null) {
            CommandStatus status = execute((getIptablesCommand() + " " + filterForwardChainRule));
            if (!status.getExitStatus().isSuccessful()) {
                kernelFailure("Failed to apply forward rules to filter table");
            }
        } else {
            writer.println(filterForwardChainRule);
        }
    }

    private void writeLocalRulesToFilterTable(PrintWriter writer) {
        if (this.localRules != null && !this.localRules.isEmpty()) {
            for (LocalRule lr : this.localRules) {
                if (writer == null) {
                    CommandStatus status = execute((getIptablesCommand() + " " + lr));
                    if (!status.getExitStatus().isSuccessful()) {
                        kernelFailure("Failed to apply local rules to filter table");
                    }
                } else {
                    writer.println(lr);
                }
            }
        }
    }

    private void writeAutoNatRulesToFilterTable(PrintWriter writer) {
        if (this.autoNatRules != null && !this.autoNatRules.isEmpty()) {
            this.autoNatRules.stream().forEach(autoNatRule -> {
                List<String> filterForwardChainRules = autoNatRule.getFilterForwardChainRule().toStrings();
                if (filterForwardChainRules != null && !filterForwardChainRules.isEmpty()) {
                    filterForwardChainRules.stream().forEach(
                            filterForwardChainRule -> writeAutoNatRulesInternal(writer, filterForwardChainRule));
                }
            });
        }
    }

    private void writeAutoNatRulesInternal(PrintWriter writer, String filterForwardChainRule) {
        if (writer == null) {
            CommandStatus status = execute((getIptablesCommand() + " " + filterForwardChainRule));
            if (!status.getExitStatus().isSuccessful()) {
                kernelFailure("Failed to apply auto nat rules");
            }
        } else {
            writer.println(filterForwardChainRule);
        }
    }

    private void writePortForwardRulesToFilterTable(PrintWriter writer) {
        if (this.portForwardRules != null && !this.portForwardRules.isEmpty()) {
            this.portForwardRules.stream().forEach(portForwardRule -> {
                List<String> filterForwardChainRules = portForwardRule.getFilterForwardChainRule().toStrings();
                if (filterForwardChainRules != null && !filterForwardChainRules.isEmpty()) {
                    filterForwardChainRules.stream().forEach(
                            filterForwardChainRule -> writeForwardRulesInternal(writer, filterForwardChainRule));
                }
            });
        }
    }

    private void writeForwardRulesInternal(PrintWriter writer, String filterForwardChainRule) {
        if (writer == null) {
            CommandStatus status = execute((getIptablesCommand() + " " + filterForwardChainRule));
            if (!status.getExitStatus().isSuccessful()) {
                kernelFailure("Failed to apply forward rules");
            }
        } else {
            writer.println(filterForwardChainRule);
        }
    }

    private void writeAdditionalRulesToFilterTable(PrintWriter writer) {
        for (String filterRule : effectiveAdditionalFilterRules()) {
            if (writer == null) {
                CommandStatus status = execute((getIptablesCommand() + " -t " + FILTER + " " + filterRule));
                if (!status.getExitStatus().isSuccessful()) {
                    kernelFailure("Failed to apply additional rules to filter table");
                }
            } else {
                writer.println(filterRule);
            }
        }
    }

    private void saveNatTable(PrintWriter writer) {
        writePortForwardRulesToNatTable(writer);
        writeAutoNatRulesToNatTable(writer);
        writeNatRulesToNatTable(writer);
        writeAdditionalRulesToNatTable(writer);
        writer.println(IptablesConfigConstants.RETURN_POSTROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_POSTROUTING_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_POSTROUTING_KURA_IPF_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_PREROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_PREROUTING_KURA_PF_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN);
    }

    private void writeNatRulesToNatTable(PrintWriter writer) {
        if (this.natRules != null && !this.natRules.isEmpty()) {
            this.natRules.stream().forEach(natRule -> writePostroutingNatRulesInternal(writer, natRule));
        }
    }

    private void writeAutoNatRulesToNatTable(PrintWriter writer) {
        if (this.autoNatRules != null && !this.autoNatRules.isEmpty()) {
            List<NatPostroutingChainRule> appliedNatPostroutingChainRules = new ArrayList<>();
            for (NATRule autoNatRule : this.autoNatRules) {
                boolean found = false;
                NatPostroutingChainRule natPostroutingChainRule = autoNatRule.getNatPostroutingChainRule();

                found = appliedNatPostroutingChainRules.stream()
                        .filter(appliedNatPostroutingChainRule -> appliedNatPostroutingChainRule
                                .equals(natPostroutingChainRule))
                        .count() > 0;
                if (!found) {
                    writePostroutingNatRulesInternal(writer, autoNatRule);
                    appliedNatPostroutingChainRules.add(natPostroutingChainRule);
                }
            }
        }
    }

    private void writePostroutingNatRulesInternal(PrintWriter writer, NATRule autoNatRule) {
        if (writer == null) {
            CommandStatus status = execute(
                    (getIptablesCommand() + " -t " + NAT + " " + autoNatRule.getNatPostroutingChainRule()));
            if (!status.getExitStatus().isSuccessful()) {
                kernelFailure("Failed to apply postrouting rules to nat table");
            }
        } else {
            writer.println(autoNatRule.getNatPostroutingChainRule());
        }
    }

    private void writePortForwardRulesToNatTable(PrintWriter writer) {
        if (this.portForwardRules != null && !this.portForwardRules.isEmpty()) {
            this.portForwardRules.stream().forEach(portForwardRule -> {
                if (writer == null) {
                    CommandStatus statusPre = execute(
                            (getIptablesCommand() + " -t " + NAT + " " + portForwardRule.getNatPreroutingChainRule()));
                    CommandStatus statusPost = execute(
                            (getIptablesCommand() + " -t " + NAT + " " + portForwardRule.getNatPostroutingChainRule()));
                    if (!statusPre.getExitStatus().isSuccessful() || !statusPost.getExitStatus().isSuccessful()) {
                        kernelFailure("Failed to apply pre/postrouting rules to nat table");
                    }
                } else {
                    writer.println(portForwardRule.getNatPreroutingChainRule());
                    writer.println(portForwardRule.getNatPostroutingChainRule());
                }
            });
        }
    }

    private void writeAdditionalRulesToNatTable(PrintWriter writer) {
        for (String natRule : this.additionalNatRules) {
            if (writer == null) {
                CommandStatus status = execute((getIptablesCommand() + " -t " + NAT + " " + natRule));
                if (!status.getExitStatus().isSuccessful()) {
                    kernelFailure("Failed to apply additional rules to nat table");
                }
            } else {
                writer.println(natRule);
            }
        }
    }

    private void saveMangleTable(PrintWriter writer) {
        writeAdditionalRulesToMangleTable(writer);
        writer.println(IptablesConfigConstants.RETURN_POSTROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_PREROUTING_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN);
        writer.println(IptablesConfigConstants.RETURN_FORWARD_KURA_CHAIN);
    }

    private void writeAdditionalRulesToMangleTable(PrintWriter writer) {
        for (String mangleRule : this.additionalMangleRules) {
            if (writer == null) {
                CommandStatus status = execute((getIptablesCommand() + " -t " + MANGLE + " " + mangleRule));
                if (!status.getExitStatus().isSuccessful()) {
                    kernelFailure("Failed to apply prerouting rules to mangle table");
                }
            } else {
                writer.println(mangleRule);
            }
        }
    }

    /*
     * Populates the localRules, portForwardRules, natRules, and autoNatRules by
     * parsing the iptables configuration file. Only Kura chains are used.
     */
    public void restore() throws KuraException {
        File iptablesFile = new File(getFirewallConfigFileName());
        if (!iptablesFile.exists()) {
            return;
        }
        List<NatPreroutingChainRule> natPreroutingChain = new ArrayList<>();
        List<NatPostroutingChainRule> natPostroutingChain = new ArrayList<>();
        List<FilterForwardChainRule> filterForwardChain = new ArrayList<>();
        try (var input = Files.newInputStream(iptablesFile.toPath())) {
            byte[] prefix = input.readNBytes(MODEL_LIMIT + 1);
            try (var reader = new BufferedReader(new InputStreamReader(
                    new SequenceInputStream(new ByteArrayInputStream(prefix), input), StandardCharsets.UTF_8))) {
                parseIptablesRules(natPreroutingChain, natPostroutingChain, filterForwardChain, reader);
            }
            parsePortForwardingRules(natPreroutingChain, natPostroutingChain);
            parseIpForwardingRules(natPreroutingChain, natPostroutingChain, filterForwardChain);
            if (prefix.length <= MODEL_LIMIT) {
                restoreFloodingProtection(prefix);
            }
        } catch (IOException e) {
            throw new KuraIOException(e, "restore() :: failed to read configuration file");
        }
    }

    private void restoreFloodingProtection(byte[] saved) {
        // Older files do not label the provider rules. Reconstruct each supported combination from
        // packaged policy and parsed business rules. Adopt it only if the entire writer output matches.
        boolean ipv6 = this instanceof IptablesConfigIPv6;
        var preset = ipv6 ? FloodingProtectionRules.IPV6 : FloodingProtectionRules.IPV4;
        IptablesConfig candidate = ipv6
                ? new IptablesConfigIPv6(this.localRules, this.portForwardRules, this.autoNatRules, this.natRules,
                        this.allowIcmp, null)
                : new IptablesConfig(this.localRules, this.portForwardRules, this.autoNatRules, this.natRules,
                        this.allowIcmp, null);
        for (boolean flooding : List.of(false, true)) {
            if (flooding) {
                candidate.setAdditionalFilterRules(new LinkedHashSet<>(preset.filterRules()));
                candidate.setAdditionalMangleRules(new LinkedHashSet<>(preset.mangleRules()));
            }
            for (boolean icmp : List.of(this.allowIcmp, !this.allowIcmp)) {
                candidate.setAllowIcmp(icmp);
                if (Arrays.equals(saved, candidate.renderRules().getBytes(StandardCharsets.UTF_8))) {
                    this.allowIcmp = icmp;
                    this.additionalFilterRules = candidate.additionalFilterRules;
                    this.additionalNatRules = candidate.additionalNatRules;
                    this.additionalMangleRules = candidate.additionalMangleRules;
                    return;
                }
            }
        }
    }

    private void parseIptablesRules(List<NatPreroutingChainRule> natPreroutingChain,
            List<NatPostroutingChainRule> natPostroutingChain, List<FilterForwardChainRule> filterForwardChain,
            BufferedReader br) throws IOException, KuraException {
        String line = null;
        boolean readingNatTable = false;
        boolean readingFilterTable = false;
        while ((line = br.readLine()) != null) {
            line = line.trim();
            // skip any predefined lines or comment lines
            if ("".equals(line) || line.startsWith("#") || line.startsWith(":") || line.contains(RETURN)) {
                continue;
            }
            if (STAR_NAT.equals(line)) {
                readingNatTable = true;
            } else if (STAR_FILTER.equals(line)) {
                readingFilterTable = true;
            } else if (COMMIT.equals(line) && readingNatTable) {
                readingNatTable = false;
            } else if (COMMIT.equals(line) && readingFilterTable) {
                readingFilterTable = false;
            } else if (readingNatTable) {
                parseNatTable(line, natPreroutingChain, natPostroutingChain);
            } else if (readingFilterTable) {
                parseFilterTable(line, filterForwardChain);
            }
        }
    }

    private void parseNatTable(String line, List<NatPreroutingChainRule> natPreroutingChain,
            List<NatPostroutingChainRule> natPostroutingChain) throws KuraException {
        if (line.startsWith("-A prerouting-kura") && !line.startsWith("-A prerouting-kura -j prerouting-kura-")) {
            natPreroutingChain.add(new NatPreroutingChainRule(line));
        } else if (line.startsWith("-A postrouting-kura")
                && !line.startsWith("-A postrouting-kura -j postrouting-kura-")) {
            natPostroutingChain.add(new NatPostroutingChainRule(line));
        }
    }

    private void parseFilterTable(String line, List<FilterForwardChainRule> filterForwardChain) throws KuraException {
        if (line.startsWith("-A forward-kura") && !line.startsWith("-A forward-kura -j forward-kura-")) {
            filterForwardChain.add(new FilterForwardChainRule(line));
        } else if (line.startsWith("-A input-kura")) {
            readInputChain(line);
        }
    }

    private void readInputChain(String line) {
        if (IptablesConfigConstants.ALLOW_ALL_TRAFFIC_TO_LOOPBACK.equals(line)
                || IptablesConfigConstants.ALLOW_ONLY_INCOMING_TO_OUTGOING.equals(line)) {
            return;
        }
        // Ignore flooding protection rules
        if (line.contains("connlimit") || line.contains("tcp-flags") || line.contains("conntrack")) {
            return;
        }
        final String lineFinal = line;
        String match = Arrays.stream(getAllowIcmp()).filter(s -> s.equals(lineFinal)).findFirst().orElse("");
        if (match != null && !match.isEmpty()) {
            this.allowIcmp = true;
            return;
        }
        match = Arrays.stream(getNotAllowIcmp()).filter(s -> s.equals(lineFinal)).findFirst().orElse("");
        if (match != null && !match.isEmpty()) {
            this.allowIcmp = false;
            return;
        }
        readLocalRule(line);
    }

    private void parseIpForwardingRules(List<NatPreroutingChainRule> natPreroutingChain,
            List<NatPostroutingChainRule> natPostroutingChain, List<FilterForwardChainRule> filterForwardChain) {
        natPostroutingChain.stream()
                .filter(natPostroutingChainRule -> natPostroutingChainRule.getType() != RuleType.PORT_FORWARDING)
                .forEach(natPostroutingChainRule -> {
                    String destinationInterface = natPostroutingChainRule.getDstInterface();
                    boolean masquerade = natPostroutingChainRule.isMasquerade();
                    String protocol = natPostroutingChainRule.getProtocol();
                    if (protocol != null) {
                        // found NAT rule, ... maybe
                        parseNatRule(natPreroutingChain, filterForwardChain, natPostroutingChainRule,
                                destinationInterface, masquerade, protocol);
                    } else {
                        // found Auto NAT rule ...
                        // match FORWARD rule to find out source interface ...
                        parseAutoNatRule(filterForwardChain, natPostroutingChainRule, destinationInterface, masquerade);
                    }
                });
    }

    private void parseAutoNatRule(List<FilterForwardChainRule> filterForwardChain,
            NatPostroutingChainRule natPostroutingChainRule, String destinationInterface, boolean masquerade) {
        filterForwardChain.stream()
                .filter(filterForwardChainRule -> natPostroutingChainRule.isMatchingForwardChainRule(
                        filterForwardChainRule) && filterForwardChainRule.getType() == RuleType.GENERIC)
                .forEach(filterForwardChainRule -> {
                    String sourceInterface = filterForwardChainRule.getInputInterface();
                    logger.debug(
                            "parseFirewallConfigurationFile() :: Parsed auto NAT rule with"
                                    + " sourceInterface: {}    destinationInterface: {}   masquerade: {}",
                            sourceInterface, destinationInterface, masquerade);

                    NATRule natRule = new NATRule(sourceInterface, destinationInterface, masquerade, RuleType.GENERIC);
                    logger.debug("parseFirewallConfigurationFile() :: Adding auto NAT rule {}", natRule);
                    this.autoNatRules.add(natRule);
                });
    }

    private void parseNatRule(List<NatPreroutingChainRule> natPreroutingChain,
            List<FilterForwardChainRule> filterForwardChain, NatPostroutingChainRule natPostroutingChainRule,
            String destinationInterface, boolean masquerade, String protocol) {
        boolean isNATrule = false;
        String source = formatIpAddress(natPostroutingChainRule.getSrcNetwork(), natPostroutingChainRule.getSrcMask());
        String destination = formatIpAddress(natPostroutingChainRule.getDstNetwork(),
                natPostroutingChainRule.getDstMask());
        if (destination == null) {
            isNATrule = true;
        }

        if (!isNATrule) {
            boolean matchFound = false;
            for (NatPreroutingChainRule natPreroutingChainRule : natPreroutingChain) {
                if (natPreroutingChainRule.getDstIpAddress().equals(natPostroutingChainRule.getDstNetwork())) {
                    matchFound = true;
                    break;
                }
            }
            if (!matchFound) {
                isNATrule = true;
            }
        }
        if (isNATrule) {
            // match FORWARD rule to find out source interface ...
            filterForwardChain.stream()
                    .filter(filterForwardChainRule -> natPostroutingChainRule.isMatchingForwardChainRule(
                            filterForwardChainRule) && filterForwardChainRule.getType() == RuleType.IP_FORWARDING)
                    .forEach(filterForwardChainRule -> {
                        String sourceInterface = filterForwardChainRule.getInputInterface();
                        logger.debug(
                                "parseFirewallConfigurationFile() :: Parsed NAT rule with"
                                        + "   sourceInterface: {}   destinationInterface: {}   masquerade: {}"
                                        + "protocol: {}  source network/host: {} destination network/host {}",
                                sourceInterface, destinationInterface, masquerade, protocol, source, destination);
                        NATRule natRule = new NATRule(sourceInterface, destinationInterface, protocol, source,
                                destination, masquerade, RuleType.IP_FORWARDING);
                        logger.debug("parseFirewallConfigurationFile() :: Adding NAT rule {}", natRule);
                        this.natRules.add(natRule);
                    });
        }
    }

    private String formatIpAddress(String address, Short mask) {
        String formatted = null;
        if (address != null) {
            formatted = new StringBuilder().append(address).append('/').append(mask).toString();
        }
        return formatted;
    }

    private void readLocalRule(String line) {
        try {
            LocalRule localRule = new LocalRule(line);
            if (Arrays.stream(NetProtocol.values()).noneMatch(protocol -> protocol.name().equals(localRule.getProtocol()))) {
                logger.debug("Ignoring input rule without an open port: {}", line);
                return;
            }
            logger.debug("parseFirewallConfigurationFile() :: Adding local rule: {}", localRule);
            this.localRules.add(localRule);
        } catch (KuraException e) {
            logger.error("Failed to parse Local Rule: {} ", line, e);
        }
    }

    private void parsePortForwardingRules(List<NatPreroutingChainRule> natPreroutingChain,
            List<NatPostroutingChainRule> natPostroutingChain) {
        natPreroutingChain.stream()
                .filter(natPreroutingChainRule -> natPreroutingChainRule.getType() == RuleType.PORT_FORWARDING)
                .forEach(natPreroutingChainRule -> {
                    // found port forwarding rule ...
                    String inboundIfaceName = natPreroutingChainRule.getInputInterface();
                    String outboundIfaceName = null;
                    String protocol = natPreroutingChainRule.getProtocol();
                    int inPort = natPreroutingChainRule.getExternalPort();
                    int outPort = natPreroutingChainRule.getInternalPort();
                    boolean masquerade = false;
                    String sport = null;
                    if (natPreroutingChainRule.getSrcPortFirst() > 0
                            && natPreroutingChainRule.getSrcPortFirst() <= natPreroutingChainRule.getSrcPortLast()) {
                        StringBuilder sbSport = new StringBuilder().append(natPreroutingChainRule.getSrcPortFirst())
                                .append(':').append(natPreroutingChainRule.getSrcPortLast());
                        sport = sbSport.toString();
                    }
                    String permittedMac = natPreroutingChainRule.getPermittedMacAddress();
                    String permittedNetwork = natPreroutingChainRule.getPermittedNetwork();
                    int permittedNetworkMask = natPreroutingChainRule.getPermittedNetworkMask();
                    String address = natPreroutingChainRule.getDstIpAddress();

                    for (NatPostroutingChainRule natPostroutingChainRule : natPostroutingChain) {
                        if (natPreroutingChainRule.getDstIpAddress().equals(natPostroutingChainRule.getDstNetwork())
                                && natPostroutingChainRule.getType() == RuleType.PORT_FORWARDING) {
                            outboundIfaceName = natPostroutingChainRule.getDstInterface();
                            if (natPostroutingChainRule.isMasquerade()) {
                                masquerade = true;
                            }
                        }
                    }
                    if (permittedNetwork == null) {
                        permittedNetwork = "0.0.0.0";
                    }
                    PortForwardRule portForwardRule = new PortForwardRule().inboundIface(inboundIfaceName)
                            .outboundIface(outboundIfaceName).address(address).protocol(protocol).inPort(inPort)
                            .outPort(outPort).masquerade(masquerade).permittedNetwork(permittedNetwork)
                            .permittedNetworkMask(permittedNetworkMask).permittedMAC(permittedMac)
                            .sourcePortRange(sport);
                    logger.debug("Adding port forward rule: {}", portForwardRule);
                    this.portForwardRules.add(portForwardRule);
                });
    }

    /*
     * Applies the rules contained in the localRules, portForwardRules, natRules,
     * and autoNatRules, force the polices for input and forward chains and apply
     * flooding protection rules if needed.
     */
    public void applyRules() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            applyPolicies();
            createKuraChains();
            applyLoopbackRules();
            applyIncomingToOutcomingRules();
            applyIcmpRules();
            writeLocalRulesToFilterTable(null);
            writePortForwardRulesToFilterTable(null);
            writeAutoNatRulesToFilterTable(null);
            writeNatRulesToFilterTable(null);
            writePortForwardRulesToNatTable(null);
            writeAutoNatRulesToNatTable(null);
            writeNatRulesToNatTable(null);
            writeAdditionalRulesToFilterTable(null);
            writeAdditionalRulesToNatTable(null);
            writeAdditionalRulesToMangleTable(null);
            createKuraChainsReturnRules();
        }
    }

    private void applyPolicies() {
        if (!execute(getIptablesCommand() + " " + String.join(" ", IptablesConfigConstants.IPTABLES_INPUT_DROP_POLICY))
                .getExitStatus().isSuccessful()) {
            kernelFailure("Failed to apply policy to chain INPUT");
        }
        if (!execute(
                getIptablesCommand() + " " + String.join(" ", IptablesConfigConstants.IPTABLES_FORWARD_DROP_POLICY))
                .getExitStatus().isSuccessful()) {
            kernelFailure("Failed to apply policy to chain FORWARD");
        }
    }

    private void createKuraChains() {
        createKuraFilterChains();
        createKuraNatChains();
        createKuraMangleChains();
    }

    private void createKuraMangleChains() {
        String rule;
        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_INPUT_KURA_CHAIN_MANGLE));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_INPUT_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_INPUT_KURA_CHAIN_MANGLE)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_OUTPUT_KURA_CHAIN_MANGLE));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_OUTPUT_KURA_CHAIN_MANGLE)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_FORWARD_KURA_CHAIN_MANGLE));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_FORWARD_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_FORWARD_KURA_CHAIN_MANGLE)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_PREROUTING_KURA_CHAIN_MANGLE));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_PREROUTING_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_PREROUTING_KURA_CHAIN_MANGLE)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_POSTROUTING_KURA_CHAIN_MANGLE));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_POSTROUTING_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_POSTROUTING_KURA_CHAIN_MANGLE))
                .getExitStatus().isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

    }

    private void createKuraNatChains() {
        String rule;
        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_INPUT_KURA_CHAIN_NAT));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_INPUT_KURA_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_INPUT_KURA_CHAIN_NAT)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_OUTPUT_KURA_CHAIN_NAT));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_OUTPUT_KURA_CHAIN_NAT)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_PREROUTING_KURA_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_PREROUTING_KURA_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_PREROUTING_KURA_CHAIN)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_PREROUTING_KURA_PF_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_PREROUTING_KURA_PF_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_PREROUTING_KURA_PF_CHAIN)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_POSTROUTING_KURA_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_POSTROUTING_KURA_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_POSTROUTING_KURA_CHAIN)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_POSTROUTING_KURA_PF_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_POSTROUTING_KURA_PF_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_POSTROUTING_KURA_PF_CHAIN)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_POSTROUTING_KURA_IPF_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_POSTROUTING_KURA_IPF_CHAIN + " -t " + NAT;
        if (!execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_POSTROUTING_KURA_IPF_CHAIN)).getExitStatus()
                .isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }
    }

    private void createKuraFilterChains() {
        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_INPUT_KURA_CHAIN));
        String rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_INPUT_KURA_CHAIN + " -t " + FILTER;
        if (!execute(
                getIptablesCommand() + " " + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_INPUT_KURA_CHAIN))
                .getExitStatus().isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_OUTPUT_KURA_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_OUTPUT_KURA_CHAIN + " -t " + FILTER;
        if (!execute(
                getIptablesCommand() + " " + String.join(" ", IptablesConfigConstants.IPTABLES_CHECK_OUTPUT_KURA_CHAIN))
                .getExitStatus().isSuccessful()
                && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_FORWARD_KURA_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_FORWARD_KURA_CHAIN + " -t " + FILTER;
        if (!execute(getIptablesCommand() + " " + String.join(" ", IPTABLES_CHECK_FORWARD_KURA_CHAIN)).getExitStatus()
                .isSuccessful() && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_FORWARD_KURA_PF_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_FORWARD_KURA_PF_CHAIN + " -t " + FILTER;
        if (!execute(getIptablesCommand() + " " + String.join(" ", IPTABLES_CHECK_FORWARD_KURA_PF_CHAIN))
                .getExitStatus().isSuccessful() && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }

        execute(getIptablesCommand() + " "
                + String.join(" ", IptablesConfigConstants.IPTABLES_CREATE_FORWARD_KURA_IPF_CHAIN));
        rule = getIptablesCommand() + " " + IptablesConfigConstants.ADD_FORWARD_KURA_IPF_CHAIN + " -t " + FILTER;
        if (!execute(getIptablesCommand() + " " + String.join(" ", IPTABLES_CHECK_FORWARD_KURA_IPF_CHAIN))
                .getExitStatus().isSuccessful() && !execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_CREATION_FAILED_MESSAGE);
        }
    }

    private void applyLoopbackRules() {
        if (!execute(
                (getIptablesCommand() + " " + IptablesConfigConstants.ALLOW_ALL_TRAFFIC_TO_LOOPBACK + " -t " + FILTER))
                .getExitStatus().isSuccessful()) {
            kernelFailure("Failed to apply rules to loopback interface");
        }
    }

    private void applyIncomingToOutcomingRules() {
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.ALLOW_ONLY_INCOMING_TO_OUTGOING + " -t "
                + FILTER)).getExitStatus().isSuccessful()) {
            kernelFailure("Failed to apply incoming/outcoming rules");
        }
    }

    private void applyIcmpRules() {
        if (this.allowIcmp) {
            for (String allowIcmpRule : getAllowIcmp()) {
                if (!execute((getIptablesCommand() + " " + allowIcmpRule + " -t " + FILTER)).getExitStatus()
                        .isSuccessful()) {
                    kernelFailure("Failed to apply required ICMP rule");
                }
            }
        } else {
            for (String doNotAllowIcmpRule : getNotAllowIcmp()) {
                if (!execute((getIptablesCommand() + " " + doNotAllowIcmpRule + " -t " + FILTER)).getExitStatus()
                        .isSuccessful()) {
                    kernelFailure("Failed to apply required ICMP rule");
                }
            }
        }
    }

    private void createKuraChainsReturnRules() {
        createKuraChainsReturnFilterRules();
        createKuraChainsReturnNatRules();
        createKuraChainsReturnMangleRules();
    }

    private void createKuraChainsReturnMangleRules() {
        String rule;
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_PREROUTING_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_POSTROUTING_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_FORWARD_KURA_CHAIN + " -t " + MANGLE;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
    }

    private void createKuraChainsReturnNatRules() {
        String rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_PREROUTING_KURA_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_PREROUTING_KURA_PF_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_POSTROUTING_KURA_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_POSTROUTING_KURA_PF_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        rule = getIptablesCommand() + " " + IptablesConfigConstants.RETURN_POSTROUTING_KURA_IPF_CHAIN + " -t " + NAT;
        if (!execute(rule).getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
    }

    private void createKuraChainsReturnFilterRules() {
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.RETURN_INPUT_KURA_CHAIN)).getExitStatus()
                .isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.RETURN_OUTPUT_KURA_CHAIN)).getExitStatus()
                .isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.RETURN_FORWARD_KURA_CHAIN)).getExitStatus()
                .isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.RETURN_FORWARD_KURA_PF_CHAIN))
                .getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
        if (!execute((getIptablesCommand() + " " + IptablesConfigConstants.RETURN_FORWARD_KURA_IPF_CHAIN))
                .getExitStatus().isSuccessful()) {
            kernelFailure(CHAIN_RETURN_RULE_FAILED_MESSAGE);
        }
    }
}
