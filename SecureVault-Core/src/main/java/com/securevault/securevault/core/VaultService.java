package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.ReplayWindow;
import java.io.IOException;
import java.sql.Connection;
import java.sql.Savepoint;
import java.sql.SQLException;
import java.util.UUID;

final class VaultService {
    private final Database database;
    private final Auth auth;
    private final SigningKeys keys;
    private final Orders orders;
    private final Audit audit = new Audit();

    VaultService(Database database, Auth auth, SigningKeys keys, StorageCipher storage) {
        this.database = database;
        this.auth = auth;
        this.keys = keys;
        this.orders = new Orders(storage, keys, auth);
    }

    Protocol.Response handle(Protocol.Request request) {
        Long actor = null;
        String event = request.operation.name();
        String resource = resource(request.payload);
        try (Connection connection = transaction()) {
            try {
                if (!ReplayWindow.fresh(request.timestamp, System.currentTimeMillis())) {
                    throw new Fault(408, "Petición vencida");
                }
                Result result;
                switch (request.operation) {
                    case LOGIN:
                        result = auth.login(connection, request);
                        break;
                    case VERIFY_LOGIN_MFA:
                        result = auth.finishLogin(connection, request);
                        break;
                    case REPORT_SECURITY_EVENT:
                        throw Fault.forbidden();
                    case CANCEL_CHALLENGE:
                        if (request.token == null) {
                            result = auth.cancelLogin(connection, request);
                            break;
                        }
                        // Authenticated challenges use the same authorization as other protected operations.
                    default:
                        Auth.Session session = auth.authenticate(connection, request.token);
                        actor = session.user.id;
                        result = dispatch(connection, request, session);
                }
                commit(connection, result, event, "CORE", resource);
                return new Protocol.Response(request.id, result.code, result.message, result.payload);
            } catch (Exception error) {
                connection.rollback();
                throw error;
            }
        } catch (Fault fault) {
            diagnostic(actor, event, "CORE", resource, fault.code);
            return Protocol.Response.status(request.id, fault.code, fault.getMessage());
        } catch (IllegalArgumentException | IOException invalid) {
            diagnostic(actor, event, "CORE", resource, 422);
            return Protocol.Response.status(request.id, 422, "Datos de entrada inválidos");
        } catch (Exception failure) {
            failure("CORE", event, failure);
            return Protocol.Response.status(request.id, 503, "Operación no disponible");
        }
    }

    boolean diagnostic(Long actor, String event, String origin, String resource, int code) {
        try (Connection connection = transaction()) {
            try {
                commit(connection, new Result(code, "", Json.object(), actor, false), event, origin, resource);
                return true;
            } catch (Exception error) {
                connection.rollback();
                throw error;
            }
        } catch (Exception error) {
            failure(origin, event, error);
            return false;
        }
    }

    private Connection transaction() throws SQLException {
        Connection connection = database.open();
        try {
            connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            connection.setAutoCommit(false);
            return connection;
        } catch (SQLException error) {
            connection.close();
            throw error;
        }
    }

    private static void commit(Connection connection, Result result, String event, String origin, String resource)
            throws Exception {
        boolean locked = false;
        Savepoint savepoint = result.auditOptional ? connection.setSavepoint() : null;
        try {
            try {
                Audit.lock(connection);
                locked = true;
                Audit.append(connection, result.actor, event, origin, resource, result.code);
            } catch (Exception error) {
                if (!result.auditOptional) {
                    // Roll back while still holding the append lock.
                    connection.rollback();
                    throw error;
                }
                connection.rollback(savepoint);
                failure(origin, event, error);
            }
            try {
                connection.commit();
            } catch (SQLException error) {
                connection.rollback();
                throw error;
            }
        } finally {
            if (locked) {
                Audit.unlock(connection);
            }
        }
    }

    private Result dispatch(Connection connection, Protocol.Request request, Auth.Session session) throws Exception {
        ObjectNode data = request.payload;
        switch (request.operation) {
            case LOGOUT:
                return auth.logout(connection, session);
            case GET_PUBLIC_KEY:
                session.requireSigner();
                return keys.get(connection, session);
            case REGISTER_PUBLIC_KEY:
                session.requireSigner();
                return keys.register(connection, data, session);
            case CREATE_ORDER:
                session.requireRole("OPERADOR");
                return orders.create(connection, data, session);
            case GET_PENDING_ORDERS:
                session.requireRole("SUPERVISOR");
                return orders.list(connection, data, session);
            case GET_ORDER_DETAILS:
                session.requireRole("SUPERVISOR");
                return orders.inspect(connection, data, session, true);
            case VERIFY_ORDER_SIGNATURE:
                session.requireRole("SUPERVISOR");
                return orders.inspect(connection, data, session, false);
            case GET_ORDER_STATUS:
                session.requireSigner();
                return orders.status(connection, data, session);
            case INIT_AUTHORIZE_ORDER:
            case INIT_REJECT_ORDER:
                session.requireRole("SUPERVISOR");
                return orders.initResolution(connection, data, session,
                        request.operation == Protocol.Operation.INIT_AUTHORIZE_ORDER);
            case VERIFY_RESOLUTION_MFA:
                session.requireRole("SUPERVISOR");
                return orders.verifyMfa(connection, request, session);
            case AUTHORIZE_ORDER:
            case REJECT_ORDER:
                session.requireRole("SUPERVISOR");
                return orders.resolve(connection, data, session, request.operation == Protocol.Operation.AUTHORIZE_ORDER);
            case GET_SECURITY_LOGS:
                session.requireRole("AUDITOR");
                return audit.list(connection, data, session);
            case RUN_CRYPTO_AUDIT:
                session.requireRole("AUDITOR");
                return audit.run(connection, data, session);
            case CANCEL_CHALLENGE:
                session.requireRole("SUPERVISOR");
                return Auth.cancelResolution(connection,
                        auth.require(connection, data, session.user, session.claims.jti), session.user.id);
            default:
                throw Fault.forbidden();
        }
    }

    private static void failure(String origin, String event, Exception error) {
        String detail = error instanceof SQLException ? " SQLState=" + ((SQLException) error).getSQLState()
                + " MySQL=" + ((SQLException) error).getErrorCode() : "";
        System.err.println(origin + " " + event + " " + error.getClass().getSimpleName() + detail);
    }

    private static String resource(ObjectNode data) {
        try {
            UUID id = data.hasNonNull("orderId") ? Json.uuid(data, "orderId")
                    : data.hasNonNull("challengeId") ? Json.uuid(data, "challengeId") : null;
            return id == null ? null : id.toString();
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }
}
