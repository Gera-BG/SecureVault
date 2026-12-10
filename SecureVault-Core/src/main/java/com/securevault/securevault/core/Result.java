package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Json;

final class Result {
    final int code;
    final String message;
    final ObjectNode payload;
    final Long actor;
    final boolean auditOptional;

    Result(int code, String message, ObjectNode payload, Long actor, boolean auditOptional) {
        this.code = code;
        this.message = message;
        this.payload = payload;
        this.actor = actor;
        this.auditOptional = auditOptional;
    }

    static Result ok(ObjectNode payload, long actor) {
        return new Result(200, "Operación completada", payload, actor, false);
    }

    static Result denied(Long actor) {
        return new Result(401, "Autenticación inválida o vencida", Json.object(), actor, false);
    }
}
