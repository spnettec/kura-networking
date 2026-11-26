/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.*;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Array;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.eclipse.kura.configuration.*;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.core.crypto.CryptoServiceImpl;
import org.junit.jupiter.api.Test;

class NmTemplateCodecTest {
    private static final String OP="12345678-1234-4123-8123-123456789abc", REV="opaque:paired:revision";

    private static final byte[] LEGACY="old-template-key".getBytes(StandardCharsets.US_ASCII);
    private static byte[] generation(int value) {byte[] key=new byte[32];Arrays.fill(key,(byte)value);return key;}
    private static CryptoServiceImpl generations(int active,byte[]...keys) {
        var bytes=new ByteArrayOutputStream();bytes.writeBytes("YOFC-KURA-KEYRING-v1\n".getBytes(StandardCharsets.US_ASCII));
        bytes.write(keys.length);bytes.write(active);bytes.write(0);
        for(byte[] key:keys){bytes.write(key.length);bytes.writeBytes(key);}
        return CryptoServiceImpl.forKeyRingRecovery(bytes.toByteArray());
    }

    private static ConfigurationRevisionService.Read view(Map<String,Object> values) {
        var component=mock(ComponentConfiguration.class);
        when(component.getPid()).thenReturn(NetworkRolesCommand.PID);
        when(component.getConfigurationProperties()).thenReturn(values);
        return new ConfigurationRevisionService.Read(component,REV);
    }
    static CryptoService crypto(int keyByte) throws Exception {
        byte[] key=new byte[32];Arrays.fill(key,(byte)keyByte);
        var service=mock(CryptoService.class);when(service.hasCustomEncryptionKey()).thenReturn(true);
        when(service.encryptAes(any(char[].class))).thenAnswer(call->encrypt(call.getArgument(0),key));
        when(service.decryptAes(any(char[].class))).thenAnswer(call->{
            String[] parts=new String((char[])call.getArgument(0)).split("-",-1);
            var decoder=Base64.getDecoder();var cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,decoder.decode(parts[0])));
            return new String(cipher.doFinal(decoder.decode(parts[1])),StandardCharsets.UTF_8).toCharArray();
        });return service;
    }
    private static char[] encrypt(char[] plain,byte[] key) throws Exception {
        byte[] iv=new byte[12];new SecureRandom().nextBytes(iv);var cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));
        return (Base64.getEncoder().encodeToString(iv)+"-"+Base64.getEncoder().encodeToString(
            cipher.doFinal(new String(plain).getBytes(StandardCharsets.UTF_8)))).toCharArray();
    }
    private static void same(Object before,Object after) {
        assertEquals(before.getClass(),after.getClass());
        if(before instanceof Password password)assertArrayEquals(password.getPassword(),((Password)after).getPassword());
        else if(before.getClass().isArray()) {
            assertEquals(Array.getLength(before),Array.getLength(after));
            for(int i=0;i<Array.getLength(before);i++)same(Array.get(before,i),Array.get(after,i));
        } else if(before instanceof List<?> list) {
            assertEquals(list.size(),((List<?>)after).size());
            for(int i=0;i<list.size();i++)same(list.get(i),((List<?>)after).get(i));
        } else assertEquals(before,after);
    }
    @Test void completeTypedTemplatePreservesPasswordProvenanceAndContainerTypes() throws Exception {
        var values=new HashMap<String,Object>();
        Object[] scalars={"encrypted:still-logical-值",new Password("encrypted:literal-secret"),true,(byte)-7,
            (short)301,702,9007199254740993L,-0.0f,-0.0d,Double.NaN,Float.POSITIVE_INFINITY,'中'};
        for(int i=0;i<scalars.length;i++)values.put("scalar."+i,scalars[i]);
        values.put("objects",scalars);values.put("ints",new int[]{1,-2});values.put("longs",new long[]{Long.MIN_VALUE});
        values.put("booleans",new boolean[]{true,false});values.put("bytes",new byte[]{Byte.MIN_VALUE});
        values.put("shorts",new short[]{Short.MAX_VALUE});values.put("floats",new float[]{-0.0f,Float.NaN});
        values.put("doubles",new double[]{Double.NEGATIVE_INFINITY});values.put("chars",new char[]{'a','中'});
        values.put("empty",new Password[0]);values.put("passwords",new Password[]{new Password("typed-secret")});
        values.put("vector",new Vector<>(List.of("v",new Password("vector-secret"))));
        values.put("list",new ArrayList<>(List.of("x",12L)));
        var service=crypto(7);var sealed=NmTemplateCodec.seal(OP,REV,view(values),service);
        assertFalse(sealed.ciphertext().contains("literal-secret"));
        assertFalse(sealed.toString().contains(OP));
        var opened=NmTemplateCodec.open(OP,REV,sealed.ciphertext(),sealed.sha256(),service);
        assertEquals(values.keySet(),opened.properties().keySet());
        values.forEach((name,value)->same(value,opened.properties().get(name)));
        assertEquals("NmTemplate.Opened[redacted]",opened.toString());
    }
    @Test void actualCoreReadsOriginalAndTwoGenerationTemplatesWithoutChangingLogicalPasswords() throws Exception {
        byte[] first=generation(0x31),second=generation(0x62);
        var old=CryptoServiceImpl.forSnapshotRecovery(LEGACY,false);
        var latest=generations(2,LEGACY,first,second);
        var values=Map.<String,Object>of("password",new Password("original-secret"),"empty",new Password(""),
            "looksEncrypted",new Password(new String(old.encryptAes("logical-value".toCharArray()))),
            "passwords",new Password[]{new Password("array-secret"),new Password("")});
        for(var writer:new CryptoServiceImpl[]{old,generations(1,LEGACY,first),latest}) {
            var sealed=NmTemplateCodec.seal(OP,REV,view(values),writer);
            assertEquals(writer!=old,sealed.ciphertext().startsWith("KURA2."));
            var opened=NmTemplateCodec.open(OP,REV,sealed.ciphertext(),sealed.sha256(),latest);
            values.forEach((name,value)->same(value,opened.properties().get(name)));
            assertFalse(sealed.ciphertext().contains("original-secret"));
        }
    }
    @Test void actualCoreAuthenticatesGenerationHeaderEvenWhenTheOuterHashIsRefreshed() throws Exception {
        byte[] active=generation(0x31);var service=generations(1,LEGACY,active);
        var sealed=NmTemplateCodec.seal(OP,REV,view(Map.of("secret",new Password("retain"))),service);
        String prefix=sealed.ciphertext().substring(0,71),id=prefix.substring(6,70);
        String known=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(LEGACY));
        for(String changed:new String[]{sealed.ciphertext().replace(id,known),sealed.ciphertext().replace(id,"0".repeat(64)),
                sealed.ciphertext().substring(71)}) {
            assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,changed,NmTemplateCodec.hash(changed),service));
        }
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,sealed.ciphertext(),sealed.sha256(),
            CryptoServiceImpl.forSnapshotRecovery(LEGACY,false)));
    }
    @Test void unknownOrMalformedGenerationTagsNeverReachTheCryptoProvider() throws Exception {
        var service=mock(CryptoService.class);when(service.hasCustomEncryptionKey()).thenReturn(true);
        for(String value:new String[]{"KURA3."+"a".repeat(64)+".AAAA-BBBB","KURA2."+"A".repeat(64)+".AAAA-BBBB",
                "KURA2.short.AAAA-BBBB","KURA2."+"a".repeat(64)+"..AAAA-BBBB","KURA2."+"a".repeat(64)+".AAAA-BBBB\n"}) {
            assertThrows(IllegalArgumentException.class,()->NmTemplateCodec.open(OP,REV,value,NmTemplateCodec.hash(value),service));
        }
        verify(service,never()).decryptAes(any(char[].class));
    }
    @Test void defaultAndLegacyProvidersCannotEncryptOrDecryptANewTemplate() throws Exception {
        var old=mock(CryptoService.class,org.mockito.Answers.CALLS_REAL_METHODS);
        assertFalse(old.hasCustomEncryptionKey());
        assertThrows(IllegalArgumentException.class,()->NmTemplateCodec.seal(OP,REV,view(Map.of()),old));
        verify(old,never()).encryptAes(any(char[].class));
        var sealed=NmTemplateCodec.seal(OP,REV,view(Map.of()),crypto(1));
        assertThrows(IllegalArgumentException.class,()->NmTemplateCodec.open(OP,REV,sealed.ciphertext(),sealed.sha256(),old));
        verify(old,never()).decryptAes(any(char[].class));
    }
    @Test void originalOperationRevisionHashAndGcmAuthenticationAllBindTheTemplate() throws Exception {
        var service=crypto(1);var sealed=NmTemplateCodec.seal(OP,REV,view(Map.of("secret",new Password("secret"))),service);
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,sealed.ciphertext(),sealed.sha256(),crypto(2)));
        assertThrows(Exception.class,()->NmTemplateCodec.open("22345678-1234-4123-8123-123456789abc",REV,sealed.ciphertext(),sealed.sha256(),service));
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,"other-revision",sealed.ciphertext(),sealed.sha256(),service));
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,sealed.ciphertext(),"a".repeat(64),service));
        String changed=sealed.ciphertext().substring(0,sealed.ciphertext().length()-5)+"AAAA=";
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,changed,NmTemplateCodec.hash(changed),service));
    }
    @Test void mismatchUnsupportedPropertiesAndOversizedSourceRefuseTheWholeExport() throws Exception {
        var service=crypto(1);
        assertThrows(Exception.class,()->NmTemplateCodec.seal(OP,"changed",view(Map.of()),service));
        assertThrows(Exception.class,()->NmTemplateCodec.seal("00000000-0000-0000-0000-000000000000",REV,view(Map.of()),service));
        var nulls=new HashMap<String,Object>();nulls.put("missing",null);
        for(var values:List.of(nulls,Map.<String,Object>of("nested",List.of(List.of("x"))),
                Map.<String,Object>of("unsupported",new Object()),Map.<String,Object>of("bad\nname","x"),
                Map.<String,Object>of("large","中".repeat(800_000))))
            assertThrows(Exception.class,()->NmTemplateCodec.seal(OP,REV,view(values),service));
        verify(service,never()).encryptAes(any(char[].class));
    }
    private static JsonObject envelope(CryptoService service) throws Exception {
        var sealed=NmTemplateCodec.seal(OP,REV,view(Map.of("x","original")),service);
        return JsonParser.parseString(new String(service.decryptAes(sealed.ciphertext().toCharArray()))).getAsJsonObject();
    }
    private static void refuses(JsonObject envelope,CryptoService service) throws Exception {
        String ciphertext=new String(service.encryptAes(envelope.toString().toCharArray()));
        assertThrows(Exception.class,()->NmTemplateCodec.open(OP,REV,ciphertext,NmTemplateCodec.hash(ciphertext),service));
    }
    @Test void authenticatedEnvelopeStillRequiresExactSchemaAndPropertyNames() throws Exception {
        var service=crypto(1);var root=envelope(service);root.addProperty("schemaVersion","1");refuses(root,service);
        root=envelope(service);root.addProperty("schemaVersion",1.5);refuses(root,service);
        root=envelope(service);root.getAsJsonObject("properties").add("bad\nname",root.getAsJsonObject("properties").remove("x"));
        refuses(root,service);
    }
    @Test void openingUsesTheSameUtf8ByteBudgetAsSealing() throws Exception {
        var service=crypto(1);var root=envelope(service);
        root.getAsJsonObject("properties").getAsJsonObject("x").addProperty("value","中".repeat(800_000));
        refuses(root,service);
    }
    @Test void primitiveArraysCannotSilentlyWidenAnIncorrectEncodedElementType() throws Exception {
        var service=crypto(1);var root=envelope(service);var array=new JsonObject();
        array.addProperty("kind","array");array.addProperty("component","INTEGER");array.addProperty("primitive",true);
        var item=new JsonObject();item.addProperty("kind","BYTE");item.addProperty("value","7");
        var items=new JsonArray();items.add(item);array.add("items",items);root.getAsJsonObject("properties").add("x",array);
        refuses(root,service);
    }
}
