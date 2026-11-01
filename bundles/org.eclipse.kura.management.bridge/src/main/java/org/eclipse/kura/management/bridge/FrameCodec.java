package org.eclipse.kura.management.bridge;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.Strictness;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** Same v1 framing as management-protocol: unsigned big-endian length and strict UTF-8 JSON. */
public final class FrameCodec {
    public static final int MAX_FRAME = 1_048_576;
    private static final Gson JSON = new GsonBuilder().serializeNulls().setStrictness(Strictness.STRICT).create();
    private FrameCodec() { }
    public static JsonObject read(ReadableByteChannel channel) throws IOException {
        ByteBuffer length = ByteBuffer.allocate(4);
        readFully(channel, length);
        int size = length.flip().getInt();
        if (size <= 0 || size > MAX_FRAME) { throw new IOException("RESOURCE_EXHAUSTED"); }
        ByteBuffer data = ByteBuffer.allocate(size);
        readFully(channel, data);
        try {
            String text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(data.flip()).toString();
            JsonObject frame = JSON.fromJson(text, JsonObject.class);
            if (frame == null || frame.get("version").getAsInt() != 1) { throw new IOException("PROTOCOL_MISMATCH"); }
            String id = frame.get("requestId").getAsString();
            String kind = frame.get("kind").getAsString();
            if (id.isEmpty() || id.length() > 64 || !(kind.equals("request") || kind.equals("response") || kind.equals("register"))
                    || frame.get("method").getAsString().length() > 128) { throw new IOException("INVALID_ARGUMENT"); }
            return frame;
        } catch (RuntimeException e) { throw new IOException("INVALID_ARGUMENT", e); }
    }
    public static void write(WritableByteChannel channel, JsonObject frame) throws IOException {
        byte[] data = JSON.toJson(frame).getBytes(StandardCharsets.UTF_8);
        if (data.length > MAX_FRAME) { throw new IOException("RESOURCE_EXHAUSTED"); }
        ByteBuffer buffer = ByteBuffer.allocate(4 + data.length).putInt(data.length).put(data).flip();
        while (buffer.hasRemaining()) { channel.write(buffer); }
    }
    private static void readFully(ReadableByteChannel channel, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) { if (channel.read(buffer) < 0) { throw new EOFException(); } }
    }
}
