package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.nio.file.*;
import java.util.*;
import org.eclipse.kura.executor.CommandExecutorService;
import org.junit.jupiter.api.Test;

/** Pure primary-renderer templates. No executor, host firewall or original
 * operation is used. Exports only into an explicit new test artifact directory. */
class OriginalLayoutTemplateTest {
    @Test void bothFamiliesAndIcmpModesExportOnlyTheActualJavaChainRenderer() throws Exception {
        String output=System.getProperty("yofc.original.template.root");
        for(boolean six:List.of(false,true))for(boolean icmp:List.of(false,true)) {
            var executor=mock(CommandExecutorService.class);
            IptablesConfig model=six?new IptablesConfigIPv6(Set.of(),Set.of(),Set.of(),Set.of(),icmp,executor)
                    :new IptablesConfig(Set.of(),Set.of(),Set.of(),Set.of(),icmp,executor);
            String text=model.renderKuraChains();assertTrue(text.startsWith("*filter\n"));assertTrue(text.endsWith("COMMIT\n"));
            assertTrue(text.contains("-I forward-kura -j forward-kura-ipf"));assertTrue(text.contains("-A input-kura -j RETURN"));
            verifyNoInteractions(executor);
            if(output!=null) {Path dir=Path.of(output);Files.createDirectories(dir);Files.writeString(dir.resolve((six?"ip6":"ip")+"-icmp-"+(icmp?"on":"off")+".save"),text,StandardOpenOption.CREATE_NEW);}
        }
    }
}
