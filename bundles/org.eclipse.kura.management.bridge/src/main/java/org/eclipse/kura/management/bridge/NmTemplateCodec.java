/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.*;
import java.lang.reflect.Array;
import java.nio.CharBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.eclipse.kura.configuration.*;
import org.eclipse.kura.crypto.CryptoService;

/** Complete original CM values, encrypted on the gateway; never a role authority.
 * The producer must use readLogicalRevisionView, not guess password prefixes.
 * Only ciphertext crosses the local bridge and no eventual plan hash is inside it.
 */
final class NmTemplateCodec {
    static final int PLAIN_LIMIT=2*1024*1024, CIPHER_LIMIT=4*1024*1024, CHUNK_SIZE=256*1024;
    record Sealed(String operationId,String revision,String ciphertext,String sha256) {
        @Override public String toString(){return "NmTemplate.Sealed[redacted]";}
    }
    record Opened(String operationId,String revision,Map<String,Object> properties) {
        @Override public String toString(){return "NmTemplate.Opened[redacted]";}
    }
    private NmTemplateCodec() { }
    static Map<String,Object> detached(Map<String,Object> properties) {
        Map<String,Object> result=new HashMap<>();
        properties.forEach((key,value)->result.put(key,decode(encode(value))));return result;
    }

    static Sealed seal(String operation,String expectedRevision,ConfigurationRevisionService.ReadView read,
            CryptoService crypto) throws Exception {
        identity(operation,expectedRevision);ready(crypto);
        require(read!=null && read.configuration()!=null && expectedRevision.equals(read.revision())
            && NetworkRolesCommand.PID.equals(read.configuration().getPid()),"CONFLICT: template paired source");
        var properties=read.configuration().getConfigurationProperties();
        require(properties!=null && properties.size()<=4096,"RESOURCE_EXHAUSTED: template properties");
        var root=new JsonObject();root.addProperty("schemaVersion",1);root.addProperty("operationId",operation);
        root.addProperty("pid",NetworkRolesCommand.PID);root.addProperty("revision",expectedRevision);
        root.addProperty("passwordEncoding","logical.v1");var values=new JsonObject();
        properties.keySet().forEach(NmTemplateCodec::propertyName);
        for(var entry:new TreeMap<>(properties).entrySet()) {
            values.add(entry.getKey(),encode(entry.getValue()));
        }
        root.add("properties",values);char[] plain=root.toString().toCharArray();
        char[] encrypted=null;
        try {
            plainBudget(plain);
            encrypted=crypto.encryptAes(plain);
            require(encrypted!=null && encrypted.length>0 && encrypted.length<=CIPHER_LIMIT,
                "RESOURCE_EXHAUSTED: encrypted template size");
            String ciphertext=new String(encrypted);cipherShape(ciphertext);
            return new Sealed(operation,expectedRevision,ciphertext,hash(ciphertext));
        } finally {Arrays.fill(plain,'\0');if(encrypted!=null)Arrays.fill(encrypted,'\0');}
    }

    static Opened open(String operation,String revision,String ciphertext,String expectedHash,CryptoService crypto)
            throws Exception {
        identity(operation,revision);ready(crypto);cipherShape(ciphertext);
        require(expectedHash!=null && expectedHash.matches("[0-9a-f]{64}") && expectedHash.equals(hash(ciphertext)),
            "CONFLICT: original encrypted template changed");
        char[] input=ciphertext.toCharArray(),plain=null;
        try {
            plain=crypto.decryptAes(input);
            require(plain!=null && plain.length<=PLAIN_LIMIT,"RESOURCE_EXHAUSTED: template plaintext");
            plainBudget(plain);
            var root=JsonParser.parseString(new String(plain)).getAsJsonObject();
            keys(root,"schemaVersion","operationId","pid","revision","passwordEncoding","properties");
            var schema=root.get("schemaVersion");
            require(schema.isJsonPrimitive() && schema.getAsJsonPrimitive().isNumber() && "1".equals(schema.getAsString())
                && operation.equals(string(root,"operationId"))
                && revision.equals(string(root,"revision")) && NetworkRolesCommand.PID.equals(string(root,"pid"))
                && "logical.v1".equals(string(root,"passwordEncoding")),"CONFLICT: original template identity");
            var values=root.getAsJsonObject("properties");require(values.size()<=4096,"RESOURCE_EXHAUSTED: template properties");
            Map<String,Object> result=new HashMap<>();
            for(var entry:values.entrySet()) {
                propertyName(entry.getKey());result.put(entry.getKey(),decode(entry.getValue().getAsJsonObject()));
            }
            return new Opened(operation,revision,result);
        } finally {Arrays.fill(input,'\0');if(plain!=null)Arrays.fill(plain,'\0');}
    }

    private static JsonObject encode(Object value) {
        require(value!=null,"UNSUPPORTED: null template value");var result=new JsonObject();
        if(value.getClass().isArray()) {
            result.addProperty("kind","array");Class<?> component=value.getClass().getComponentType();
            result.addProperty("component",component==Object.class?"OBJECT":kind(box(component)));
            result.addProperty("primitive",component.isPrimitive());var items=new JsonArray();
            int length=Array.getLength(value);require(length<=16384,"RESOURCE_EXHAUSTED: template array");
            for(int i=0;i<length;i++)items.add(scalar(Array.get(value,i)));
            result.add("items",items);return result;
        }
        if(value instanceof List<?> list) {
            result.addProperty("kind",value instanceof Vector<?>?"vector":"list");var items=new JsonArray();
            require(list.size()<=16384,"RESOURCE_EXHAUSTED: template collection");
            for(Object item:list)items.add(scalar(item));result.add("items",items);return result;
        }
        return scalar(value);
    }
    private static JsonObject scalar(Object value) {
        require(value!=null,"UNSUPPORTED: null template item");String kind=kind(value.getClass());
        var result=new JsonObject();result.addProperty("kind",kind);
        result.addProperty("value",value instanceof Password password?new String(password.getPassword()):value.toString());
        return result;
    }
    private static Object decode(JsonObject value) {
        String kind=string(value,"kind");
        if(kind.equals("array") || kind.equals("list") || kind.equals("vector")) {
            if(kind.equals("array"))keys(value,"kind","component","primitive","items");
            else keys(value,"kind","items");
            var items=value.getAsJsonArray("items");require(items.size()<=16384,"RESOURCE_EXHAUSTED: template collection");
            List<Object> decoded=new ArrayList<>();for(var item:items)decoded.add(decodeScalar(item.getAsJsonObject()));
            if(kind.equals("list"))return decoded;if(kind.equals("vector"))return new Vector<>(decoded);
            var flag=value.get("primitive");require(flag.isJsonPrimitive() && flag.getAsJsonPrimitive().isBoolean(),"CONFLICT: template array kind");
            String type=string(value,"component");Class<?> component=type.equals("OBJECT")?Object.class:boxed(type);
            for(Object item:decoded)require(component==Object.class || item.getClass()==component,
                "CONFLICT: template array element type");
            if(flag.getAsBoolean())component=primitive(component);
            Object array=Array.newInstance(component,decoded.size());
            for(int i=0;i<decoded.size();i++)Array.set(array,i,decoded.get(i));return array;
        }
        return decodeScalar(value);
    }
    private static Object decodeScalar(JsonObject value) {
        keys(value,"kind","value");String text=string(value,"value");
        return switch(string(value,"kind")) {
            case "STRING"->text;case "PASSWORD"->new Password(text);
            case "BOOLEAN"->{require(text.equals("true")||text.equals("false"),"CONFLICT: template Boolean");yield Boolean.valueOf(text);}
            case "BYTE"->Byte.valueOf(text);case "SHORT"->Short.valueOf(text);case "INTEGER"->Integer.valueOf(text);
            case "LONG"->Long.valueOf(text);case "FLOAT"->Float.valueOf(text);case "DOUBLE"->Double.valueOf(text);
            case "CHARACTER"->{require(text.length()==1,"CONFLICT: template character");yield text.charAt(0);}
            default->throw new IllegalArgumentException("UNSUPPORTED: template scalar");
        };
    }
    private static String kind(Class<?> value) {
        if(value==String.class)return "STRING";if(value==Password.class)return "PASSWORD";
        if(value==Boolean.class)return "BOOLEAN";if(value==Byte.class)return "BYTE";if(value==Short.class)return "SHORT";
        if(value==Integer.class)return "INTEGER";if(value==Long.class)return "LONG";if(value==Float.class)return "FLOAT";
        if(value==Double.class)return "DOUBLE";if(value==Character.class)return "CHARACTER";
        throw new IllegalArgumentException("UNSUPPORTED: template value type");
    }
    private static Class<?> boxed(String kind) {
        return switch(kind) {
            case "STRING"->String.class;case "PASSWORD"->Password.class;case "BOOLEAN"->Boolean.class;case "BYTE"->Byte.class;
            case "SHORT"->Short.class;case "INTEGER"->Integer.class;case "LONG"->Long.class;case "FLOAT"->Float.class;
            case "DOUBLE"->Double.class;case "CHARACTER"->Character.class;
            default->throw new IllegalArgumentException("UNSUPPORTED: template array component");
        };
    }
    private static Class<?> box(Class<?> c) {
        if(!c.isPrimitive())return c;
        if(c==boolean.class)return Boolean.class;if(c==byte.class)return Byte.class;if(c==short.class)return Short.class;
        if(c==int.class)return Integer.class;if(c==long.class)return Long.class;if(c==float.class)return Float.class;
        if(c==double.class)return Double.class;if(c==char.class)return Character.class;
        throw new IllegalArgumentException("UNSUPPORTED: template primitive");
    }
    private static Class<?> primitive(Class<?> c) {
        if(c==Boolean.class)return boolean.class;if(c==Byte.class)return byte.class;if(c==Short.class)return short.class;
        if(c==Integer.class)return int.class;if(c==Long.class)return long.class;if(c==Float.class)return float.class;
        if(c==Double.class)return double.class;if(c==Character.class)return char.class;
        throw new IllegalArgumentException("CONFLICT: template primitive component");
    }
    static void identity(String operation,String revision) {
        require(operation!=null && operation.length()==36,"INVALID_ARGUMENT: template operation");
        UUID id=UUID.fromString(operation);require(!id.equals(new UUID(0,0)) && id.toString().equals(operation),"INVALID_ARGUMENT: template operation");
        require(revision!=null && !revision.isEmpty() && revision.length()<=512 && revision.chars().allMatch(c->c>=33 && c<=126),"INVALID_ARGUMENT: template revision");
    }
    static String hash(String value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }
    private static void ready(CryptoService crypto) {
        require(crypto!=null && crypto.hasCustomEncryptionKey(),"UNSUPPORTED: configured encryption key required for a complete template");
    }
    private static void propertyName(String key) {
        require(key!=null && !key.isEmpty() && key.length()<=1024
            && key.chars().noneMatch(Character::isISOControl),"CONFLICT: template property name");
    }
    private static void plainBudget(char[] plain) throws Exception {
        var bytes=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(plain));
        try {require(bytes.remaining()<=PLAIN_LIMIT,"RESOURCE_EXHAUSTED: complete template size");}
        finally {if(bytes.hasArray())Arrays.fill(bytes.array(),(byte)0);}
    }
    private static void cipherShape(String value) {
        require(value!=null && !value.isEmpty() && value.length()<=CIPHER_LIMIT
            && value.matches("(?:KURA2\\.[0-9a-f]{64}\\.)?[A-Za-z0-9+/=]+-[A-Za-z0-9+/=]+"),"CONFLICT: encrypted template format");
    }
    static void keys(JsonObject object,String...names) {
        require(object.keySet().equals(Set.of(names)),"CONFLICT: template object fields");
    }
    static String string(JsonObject object,String key) {
        var value=object.get(key);require(value!=null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString(),"CONFLICT: template text field");return value.getAsString();
    }
    static void require(boolean value,String message) {if(!value)throw new IllegalArgumentException(message);}
}
