/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.List;
import org.eclipse.kura.configuration.*;
import org.junit.jupiter.api.Test;
class RecoveryCompletionCommandTest {
    JsonObject input() {
        var p=new JsonObject();p.add("challenge",new RecoveryVerificationCommandTest().params());
        p.addProperty("completionId","complete-11111111-1111-1111-1111-111111111111");
        for(String key:new String[]{"decisionSha256","healthReceiptSha256","policySha256"}){p.addProperty(key,"a".repeat(64));}
        p.addProperty("notAfterUnixMillis",System.currentTimeMillis()+30000);
        var bounds=new JsonObject();bounds.addProperty("sourceCount",1);bounds.addProperty("managedCount",1);bounds.addProperty("propertyCount",2);bounds.add("materializedSelfPids",new JsonArray());p.add("bounds",bounds);return p;
    }
    @Test void strictWriteContractRejectsPathsTypesUnknownFieldsAndMalformedBoundsBeforeServiceCall() throws Exception {
        for(int kind=0;kind<6;kind++) {
            var p=input();switch(kind){case 0:p.addProperty("path","/forbidden");break;case 1:p.addProperty("notAfterUnixMillis",1.5);break;
                case 2:p.getAsJsonObject("bounds").addProperty("sourceCount",-1);break;case 3:p.addProperty("decisionSha256","bad");break;
                case 4:p.getAsJsonObject("challenge").addProperty("expectedValue","forbidden");break;default:p.remove("bounds");}
            var service=mock(RecoveryCompletionService.class);assertThrows(IllegalArgumentException.class,()->RecoveryCompletionCommand.complete(service,p));verifyNoInteractions(service);
        }
    }
    @Test void bridgeCompletionIsIndependentlyDisabledAndItsServiceIsOptional() throws Exception {
        String property="kura.management.recovery.completion.enabled",prior=System.getProperty(property);
        try {
            var frame=new JsonObject();frame.addProperty("method","kura.recovery.complete");frame.add("params",input());
            System.clearProperty(property);var bridge=new ManagementBridge();bridge.setConfigurationService(mock(ConfigurationService.class));assertEquals("FORBIDDEN",bridge.handle(frame).get("error").getAsString());
            System.setProperty(property,"true");bridge=new ManagementBridge();bridge.setConfigurationService(mock(ConfigurationService.class));assertEquals("UNSUPPORTED",bridge.handle(frame).get("error").getAsString());
            var service=mock(RecoveryCompletionService.class);when(service.complete(any())).thenReturn(new RecoveryCompletionService.Report(1,"complete","rec","a","b","c",123,true,false,null));bridge.setRecoveryCompletionService(service);
            assertTrue(bridge.handle(frame).getAsJsonObject("result").get("writeReleaseCommitted").getAsBoolean());bridge.unsetRecoveryCompletionService(service);assertEquals("UNSUPPORTED",bridge.handle(frame).get("error").getAsString());
        } finally {if(prior==null){System.clearProperty(property);}else{System.setProperty(property,prior);}}
    }
}
