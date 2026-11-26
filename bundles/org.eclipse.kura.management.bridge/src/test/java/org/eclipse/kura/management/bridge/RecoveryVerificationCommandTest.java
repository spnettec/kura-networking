/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.List;
import org.eclipse.kura.configuration.*;
import org.junit.jupiter.api.Test;
class RecoveryVerificationCommandTest {
    JsonObject params() {
        var p=new JsonObject();p.addProperty("recoveryId","rec-11111111-1111-1111-1111-111111111111");
        p.addProperty("snapshotSha256","a".repeat(64));p.addProperty("nonce","b".repeat(64));
        var components=new JsonArray();components.add("single");p.add("componentPids",components);
        var checks=new JsonArray();checks.add("business.check");p.add("checkIds",checks);return p;
    }
    RecoveryVerificationService verifier() throws Exception {
        var service=mock(RecoveryVerificationService.class);
        when(service.verify(any())).thenAnswer(call->{var p=(RecoveryVerificationService.Challenge)call.getArgument(0);
            return new RecoveryVerificationService.Report(1,p.recoveryId(),p.snapshotSha256(),p.nonce(),123,5,true,true,true,1,2,true,
                List.of(new RecoveryVerificationService.ComponentState("single",true)),List.of(new RecoveryVerificationService.CheckState("business.check",true)),1,List.of());});
        return service;
    }
    @Test void exactReadContractReturnsTypedEvidenceAndRejectsCallerExpectedValues() throws Exception {
        var service=verifier();var result=RecoveryVerificationCommand.read(service,params());assertTrue(result.get("ordinaryWritesBlocked").getAsBoolean());
        assertEquals(123,result.get("processId").getAsLong());assertFalse(result.has("confirmToken"));
        for(int kind=0;kind<6;kind++) {
            var input=params();switch(kind){
                case 0:input.addProperty("expectedValue","forbidden");break;
                case 1:input.addProperty("nonce","wrong");break;
                case 2:input.getAsJsonArray("componentPids").add("single");break;
                case 3:input.add("checkIds",new JsonArray());break;
                case 4:input.getAsJsonArray("checkIds").add(1);break;
                default:input.add("componentPids",JsonNull.INSTANCE);
            }
            reset(service);assertThrows(IllegalArgumentException.class,()->RecoveryVerificationCommand.read(service,input));verifyNoInteractions(service);
        }
    }
    @Test void bridgeIsDefaultDisabledAndOptionalVerifierNeverBecomesStartupDependency() throws Exception {
        String property="kura.management.recovery.verification.enabled",prior=System.getProperty(property);
        try {
            System.clearProperty(property);var frame=new JsonObject();frame.addProperty("method","kura.recovery.verify");frame.add("params",params());
            var bridge=new ManagementBridge();bridge.setConfigurationService(mock(ConfigurationService.class));
            assertEquals("FORBIDDEN",bridge.handle(frame).get("error").getAsString());
            System.setProperty(property,"true");bridge=new ManagementBridge();bridge.setConfigurationService(mock(ConfigurationService.class));
            assertEquals("UNSUPPORTED",bridge.handle(frame).get("error").getAsString());
            var service=verifier();bridge.setRecoveryVerificationService(service);assertTrue(bridge.handle(frame).has("result"));
            bridge.unsetRecoveryVerificationService(service);assertEquals("UNSUPPORTED",bridge.handle(frame).get("error").getAsString());
        } finally {if(prior==null){System.clearProperty(property);}else{System.setProperty(property,prior);}}
    }
}
