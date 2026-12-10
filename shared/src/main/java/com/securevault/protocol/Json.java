package com.securevault.protocol;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.StreamWriteFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.util.UUID;

public final class Json {
    private static final ObjectMapper MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(12)
                    .maxStringLength(Frames.MAX).maxTokenCount(120000).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .disable(StreamWriteFeature.AUTO_CLOSE_TARGET)
            .disable(StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final ObjectReader FIELD_READER = MAPPER.readerFor(JsonNode.class)
            .without(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private Json() {}

    public static ObjectNode object() {
        return MAPPER.createObjectNode();
    }

    public static ObjectNode parse(byte[] input) throws IOException {
        JsonNode value = MAPPER.readTree(input);
        if (!(value instanceof ObjectNode)) {
            throw new IOException("Se esperaba un objeto JSON");
        }
        return (ObjectNode) value;
    }

    public static byte[] encode(ObjectNode node) throws IOException {
        return MAPPER.writeValueAsBytes(node);
    }

    static JsonGenerator writer(OutputStream target) throws IOException {
        return MAPPER.getFactory().createGenerator(target);
    }

    static JsonParser parser(byte[] value) throws IOException {
        return MAPPER.getFactory().createParser(value);
    }

    static JsonNode field(JsonParser parser) throws IOException {
        return FIELD_READER.readValue(parser);
    }

    static void tree(JsonGenerator generator, ObjectNode node) throws IOException {
        MAPPER.writeTree(generator, node);
    }

    public static String string(JsonNode node, String field, int max) {
        JsonNode value = node.path(field);
        if (!value.isTextual() || value.textValue().isEmpty() || value.textValue().length() > max) {
            throw new IllegalArgumentException("Campo inválido: " + field);
        }
        return value.textValue();
    }

    public static long number(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!value.isIntegralNumber() || !value.canConvertToLong()) {
            throw new IllegalArgumentException("Campo inválido: " + field);
        }
        return value.longValue();
    }

    public static UUID uuid(JsonNode node, String field) {
        String value = string(node, field, 36);
        UUID uuid = UUID.fromString(value);
        if (!uuid.toString().equals(value)) {
            throw new IllegalArgumentException("UUID inválido");
        }
        return uuid;
    }

    public static byte[] binary(JsonNode node, String field, int max) throws IOException {
        JsonNode value = node.path(field);
        if (!value.isBinary() && (!value.isTextual() || value.textValue().length() > ((max + 2L) / 3) * 4)) {
            throw new IllegalArgumentException("Campo binario inválido: " + field);
        }
        byte[] bytes = value.binaryValue();
        if (bytes == null || bytes.length == 0 || bytes.length > max) {
            throw new IllegalArgumentException("Campo binario fuera de límite: " + field);
        }
        return bytes;
    }

    public static ObjectNode child(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!(value instanceof ObjectNode)) {
            throw new IllegalArgumentException("Se esperaba un objeto en " + field);
        }
        return (ObjectNode) value;
    }
}
