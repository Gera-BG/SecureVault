package com.securevault.protocol;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

public final class OrderData {
    public static final int MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
    public final UUID id;
    public final BigDecimal amount;
    public final String beneficiary;
    public final String description;
    public final long created;
    public final List<Document> documents;

    public OrderData(UUID id, BigDecimal amount, String beneficiary, String description,
            long created, List<Document> documents) {
        if (id == null || created < 0 || created > 253402300799999L || documents.size() < 1 || documents.size() > 5
                || documents.stream().mapToLong(Document::size).sum() > MAX_DOCUMENT_BYTES
                || amount.signum() <= 0 || amount.compareTo(new BigDecimal("9999999999999999.99")) > 0
                || amount.scale() > 2 || amount.scale() < 0) {
            throw new IllegalArgumentException("Monto, fecha o cantidad o tamaño de archivos inválidos");
        }
        this.id = id;
        this.amount = amount.setScale(2, RoundingMode.UNNECESSARY);
        this.beneficiary = text(beneficiary, 200, 800);
        this.description = text(description, 3000, 12000);
        this.created = created;
        this.documents = Collections.unmodifiableList(new ArrayList<>(documents));
    }

    public byte[] canonical(long operator) {
        Canonical signer = new Canonical("SecureVault:order").number(operator).text(id.toString())
                .text(amount.toPlainString()).text(beneficiary).text(description).number(created).number(documents.size());
        for (int i = 0; i < documents.size(); i++) {
            Document item = documents.get(i);
            signer.number(i + 1).text(item.name).text(item.type).number(item.size()).bytes(item.digest);
        }
        return signer.encode();
    }

    public ObjectNode json() {
        ObjectNode data = Json.object().put("orderId", id.toString()).put("amount", amount.toPlainString())
                .put("beneficiary", beneficiary).put("description", description).put("created", created);
        ArrayNode attachments = data.putArray("documents");
        for (Document item : documents) {
            attachments.add(Json.object().put("name", item.name).put("type", item.type)
                    .put("content", item.data()));
        }
        return data;
    }

    public static OrderData fromJson(ObjectNode node) throws IOException, GeneralSecurityException {
        JsonNode list = node.path("documents");
        if (!list.isArray() || list.size() < 1 || list.size() > 5) {
            throw new IllegalArgumentException("Se requieren de uno a cinco documentos");
        }
        List<Document> documents = new ArrayList<>();
        int remaining = MAX_DOCUMENT_BYTES;
        for (JsonNode entry : list) {
            byte[] data = Json.binary(entry, "content", remaining);
            documents.add(new Document(Json.string(entry, "name", 255), Json.string(entry, "type", 100), data));
            remaining -= data.length;
        }
        String amount = Json.string(node, "amount", 20);
        if (!amount.matches("[0-9]{1,16}(\\.[0-9]{1,2})?")) {
            throw new IllegalArgumentException("Monto inválido");
        }
        return new OrderData(Json.uuid(node, "orderId"), new BigDecimal(amount), Json.string(node, "beneficiary", 200),
                Json.string(node, "description", 3000), Json.number(node, "created"), documents);
    }

    public static String text(String value, int maxChars, int maxBytes) {
        if (value == null || value.trim().isEmpty() || value.length() > maxChars
                || !StandardCharsets.UTF_8.newEncoder().canEncode(value)
                || value.getBytes(StandardCharsets.UTF_8).length > maxBytes || value.indexOf(0) >= 0) {
            throw new IllegalArgumentException("Texto inválido o fuera de límite");
        }
        return value;
    }

    public static final class Document {
        public final String name;
        public final String type;
        private final byte[] data;
        private final byte[] digest;

        public Document(String name, String type, byte[] data) throws GeneralSecurityException {
            this.name = text(name, 255, 1020);
            if (".".equals(name) || "..".equals(name) || name.matches(".*[\\\\/:*?\"<>|].*")
                    || name.chars().anyMatch(Character::isISOControl) || !type.matches("[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+")
                    || type.length() > 100 || data.length == 0 || data.length > MAX_DOCUMENT_BYTES) {
                throw new IllegalArgumentException("Adjunto inválido");
            }
            this.type = type;
            this.data = data.clone();
            this.digest = Crypto.sha256(this.data);
        }

        public int size() {
            return data.length;
        }

        public byte[] data() {
            return data.clone();
        }

        public byte[] digest() {
            return digest.clone();
        }
    }
}
