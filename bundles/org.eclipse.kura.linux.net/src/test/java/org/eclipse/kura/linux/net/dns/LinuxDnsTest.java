/*******************************************************************************
 * Copyright (c) 2023, 2026 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 ******************************************************************************/
package org.eclipse.kura.linux.net.dns;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.BeforeEach;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.eclipse.kura.net.IPAddress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class LinuxDnsTest {

    @TempDir
    java.nio.file.Path directory;
    private String RESOLV_FILE_PATH;
    @BeforeEach
    void paths() { this.RESOLV_FILE_PATH = directory.resolve("resolv.conf").toString(); }
    private static final String RESOLV_FILE_CONTENT = "search example.com\nnameserver 1.2.3.4\n";

    private LinuxDns linuxDns;

    @AfterEach
    public void tearDown() {
        deleteTemporaryFile();
    }

    @Test
    public void shouldAddOnlyNameserversInResolvFile() throws IOException {
        givenResolvFile(RESOLV_FILE_CONTENT);
        givenLinuxDns(RESOLV_FILE_PATH);

        whenSetDnServers(Arrays.asList("8.8.8.8", "8.8.4.4"));

        thenFileIsUpdated(Arrays.asList("8.8.8.8", "8.8.4.4"));
    }

    @Test
    void readEffectiveResolverThroughSymlinkWithoutChangingPermissions() throws IOException {
        Path resolver = Path.of(this.RESOLV_FILE_PATH);
        Path active = this.directory.resolve("active");
        Files.createSymbolicLink(resolver, active.getFileName());
        Files.writeString(active, "search example.test\n nameserver\t192.0.2.10 # wired\n"
                + "nameserver 2001:db8::a ; v6\n");
        var originalMode = PosixFilePermissions.fromString("rw-------");
        Files.setPosixFilePermissions(active, originalMode);
        givenLinuxDns(this.RESOLV_FILE_PATH);

        assertEquals(Set.of(IPAddress.parseHostAddress("192.0.2.10"), IPAddress.parseHostAddress("2001:db8::a")),
                this.linuxDns.readDnsServers());
        assertEquals(originalMode, Files.getPosixFilePermissions(active));
        assertEquals(active.getFileName(), Files.readSymbolicLink(resolver));

        Files.writeString(active, "# No nameservers selected\n");
        assertEquals(Set.of(), this.linuxDns.readDnsServers());
    }

    @Test
    void failedObservationLeavesMissingFileAbsentAndRejectsPartialResults() throws IOException {
        Path resolver = Path.of(this.RESOLV_FILE_PATH);
        givenLinuxDns(this.RESOLV_FILE_PATH);
        assertThrows(IOException.class, this.linuxDns::readDnsServers);
        assertFalse(Files.exists(resolver));

        Files.writeString(resolver, "nameserver 192.0.2.10\nnameserver invalid.test\n");
        assertThrows(IOException.class, this.linuxDns::readDnsServers);
    }

    @Test
    void effectiveResolverReaderKeepsTheZoneAndNormalizesItsNumericForm() throws IOException {
        var network = NetworkInterface.getByInetAddress(InetAddress.getLoopbackAddress());
        String address = "fe80::53";
        Path file = Path.of(this.RESOLV_FILE_PATH);
        Files.writeString(file, "nameserver " + address + "%" + network.getName() + "\n"
                + "nameserver " + address + "%" + network.getIndex() + "\n");
        givenLinuxDns(this.RESOLV_FILE_PATH);
        var endpoint = new DnsResolver(IPAddress.parseHostAddress(address), network.getName(), network.getIndex());
        assertEquals(Set.of(endpoint), this.linuxDns.readResolverEndpoints());

        Files.writeString(file, "nameserver 2001:db8::53%" + network.getName() + "\n");
        assertThrows(IOException.class, this.linuxDns::readResolverEndpoints);
    }

    private void givenResolvFile(String lines) throws IOException {
        FileWriter fileWriter = new FileWriter(RESOLV_FILE_PATH);
        PrintWriter printWriter = new PrintWriter(fileWriter);
        printWriter.print(RESOLV_FILE_CONTENT);
        printWriter.close();
    }

    private void givenLinuxDns(String filePath) {
        this.linuxDns = new LinuxDns(filePath, new String[0]);
    }

    private void whenSetDnServers(List<String> addresses) throws UnknownHostException {
        Set<IPAddress> servers = new HashSet<>();
        for (String address : addresses) {
            servers.add(IPAddress.parseHostAddress(address));
        }
        this.linuxDns.setDnServers(servers);
    }

    private void thenFileIsUpdated(List<String> addresses) throws IOException {
        List<String> expectedLines = new ArrayList<>();
        expectedLines.add("search example.com");
        addresses.forEach(expectedLines::add);

        Path path = Paths.get(RESOLV_FILE_PATH);
        Stream<String> lines = Files.lines(path);
        String data = lines.collect(Collectors.joining("\n")).trim();
        lines.close();

        expectedLines.forEach(line -> assertTrue(data.contains(line)));
    }

    private void deleteTemporaryFile() {
        File resolvFile = new File(RESOLV_FILE_PATH);
        resolvFile.delete();
    }
}
