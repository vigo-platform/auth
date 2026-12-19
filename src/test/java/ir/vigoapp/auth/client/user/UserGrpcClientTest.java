package ir.vigoapp.auth.client.user;

import io.grpc.*;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.micrometer.core.instrument.binder.grpc.ObservationGrpcClientInterceptor;
import ir.vigoapp.auth.client.user.model.InvitationCompletion;
import java.io.IOException;
import java.net.SocketException;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.tracing.handler.PropagatingSenderTracingObservationHandler;
import io.micrometer.tracing.otel.bridge.OtelCurrentTraceContext;
import io.micrometer.tracing.otel.bridge.OtelPropagator;
import io.micrometer.tracing.otel.bridge.OtelTracer;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import ir.vigoapp.auth.client.user.exception.UserClientException;
import ir.vigoapp.auth.client.user.model.ChangePasswordCommand;
import ir.vigoapp.auth.client.user.model.CreateUserCommand;
import ir.vigoapp.auth.client.user.model.UserAccount;
import ir.vigoapp.auth.config.ApplicationProperties;
import ir.vigoapp.auth.config.UserGrpcConfig;
import ir.vigoapp.contracts.user.v1.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.*;

class UserGrpcClientTest {
    private final ObservationRegistry observations = ObservationRegistry.create();
    private final AtomicReference<String> receivedTraceparent = new AtomicReference<>();
    private Server server;
    private ApplicationProperties properties;
    private ManagedChannel channel;
    private UserGrpcClient client;
    private final FakeUser user = new FakeUser();

    @BeforeEach
    void start() throws Exception {
        var service = ServerInterceptors.intercept(user, new ServerInterceptor() {
            @Override
            public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
                    ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
                receivedTraceparent.set(headers.get(Metadata.Key.of("traceparent", Metadata.ASCII_STRING_MARSHALLER)));
                return next.startCall(call, headers);
            }
        });
        properties = new ApplicationProperties();
        var config = new UserGrpcConfig(properties);
        try {
            server = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0))
                    .addService(service).build().start();
            properties.getUserGrpc().setHost("127.0.0.1");
            properties.getUserGrpc().setPort(server.getPort());
            channel = config.userGrpcChannel(observations);
        } catch (IOException e) {
            // Sandboxed runners may disallow even a loopback listener. Keep exercising the generated stubs.
            if (!(e.getCause() instanceof SocketException socket) || !"Operation not permitted".equals(socket.getMessage())) throw e;
            String name = InProcessServerBuilder.generateName();
            server = InProcessServerBuilder.forName(name).addService(service).build().start();
            channel = InProcessChannelBuilder.forName(name).disableRetry()
                    .intercept(new ObservationGrpcClientInterceptor(observations)).build();
        }
        client = new UserGrpcClient(config.userServiceStub(channel), properties);
    }

    @AfterEach
    void stop() throws Exception {
        if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        if (server != null) server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @Test
    void propagatesTheRequestTraceToUserService() {
        var propagators = ContextPropagators.create(W3CTraceContextPropagator.getInstance());
        try (var telemetry = OpenTelemetrySdk.builder().setPropagators(propagators).build()) {
            var otelTracer = telemetry.getTracer("auth-test");
            var tracer = new OtelTracer(otelTracer, new OtelCurrentTraceContext(), event -> {});
            observations.observationConfig().observationHandler(new PropagatingSenderTracingObservationHandler<>(
                    tracer, new OtelPropagator(propagators, otelTracer)));

            var requestSpan = tracer.nextSpan().name("registration").start();
            try (var scope = tracer.withSpan(requestSpan)) {
                client.createUser(new CreateUserCommand("user@example.com", null, "A", "B", "hash"));
                assertThat(receivedTraceparent.get()).matches("00-" + requestSpan.context().traceId() + "-[0-9a-f]{16}-[0-9a-f]{2}")
                        .doesNotContain("-" + requestSpan.context().spanId() + "-");
            } finally {
                requestSpan.end();
            }
        }
    }

    @Test
    void allEightMethodsTransferFieldsAndReturnDomainModels() {
        var login = client.getLoginInfoByEmail("user@example.com");
        assertThat(login.passwordHash()).isEqualTo("encoded-hash");
        assertThat(login.user().credentialsExpired()).isTrue();
        assertThat(login.user().status()).isEqualTo(UserAccount.AccountStatus.ACTIVE);
        assertThat(login.user().roles()).containsExactly("USER");
        assertThat(login.user().phone()).isNull();
        assertThat(login.user().emailVerified()).isTrue();
        assertThat(login.user().credentialVersion()).isEqualTo(3);
        client.getLoginInfoByPhone("+989121234567");
        client.getLoginInfoById(7);
        assertThat(client.getUserById(7).userId()).isEqualTo(7);
        assertThat(client.checkEmailExists("user@example.com")).isTrue();
        assertThat(client.checkPhoneExists("+989121234567")).isFalse();
        assertThat(client.createUser(new CreateUserCommand("user@example.com", null, "A", "B", "hash"))
                .userId()).isEqualTo(7);
        assertThat(client.changeUserPassword(new ChangePasswordCommand(7, "next-hash", 3))).isEqualTo(4);
        assertThat(user.requests).hasSize(8);
        assertThat(((GetUserLoginInfoByEmailRequest) user.requests.get(0)).getEmail()).isEqualTo("user@example.com");
        assertThat(((GetUserLoginInfoByPhoneRequest) user.requests.get(1)).getPhone()).isEqualTo("+989121234567");
        assertThat(((GetUserLoginInfoByIdRequest) user.requests.get(2)).getUserId()).isEqualTo(7);
        assertThat(((GetUserByIdRequest) user.requests.get(3)).getUserId()).isEqualTo(7);
        assertThat(((CheckEmailExistsRequest) user.requests.get(4)).getEmail()).isEqualTo("user@example.com");
        assertThat(((CheckPhoneExistsRequest) user.requests.get(5)).getPhone()).isEqualTo("+989121234567");
        var create = (CreateUserRequest) user.requests.get(6);
        assertThat(create.getEmail()).isEqualTo("user@example.com");
        assertThat(create.hasPhone()).isFalse();
        assertThat(create.getFirstName()).isEqualTo("A");
        assertThat(create.getLastName()).isEqualTo("B");
        assertThat(create.getPasswordHash()).isEqualTo("hash");
        var change = (ChangeUserPasswordRequest) user.requests.get(7);
        assertThat(change.getUserId()).isEqualTo(7);
        assertThat(change.getExpectedCredentialVersion()).isEqualTo(3);
        assertThat(change.getNewPasswordHash()).isEqualTo("next-hash");
    }

    @Test
    void preservesOptionalIdentifiersAndRedactsCredentials() {
        var command = new CreateUserCommand(null, "+989121234567", null, null, "original-salted-hash");
        client.createUser(command);
        var create = (CreateUserRequest) user.requests.get(0);
        assertThat(create.hasEmail()).isFalse();
        assertThat(create.getPhone()).isEqualTo("+989121234567");
        assertThat(create.getPasswordHash()).isEqualTo("original-salted-hash");
        assertThat(command.toString()).doesNotContain("original-salted-hash");
        assertThat(new ChangePasswordCommand(7, "secret", 3).toString()).doesNotContain("secret");
        assertThat(client.getLoginInfoById(7).toString()).doesNotContain("encoded-hash");
    }

    @ParameterizedTest
    @CsvSource({"NOT_FOUND", "INVALID_ARGUMENT"})
    void phoneLookupSupportsAUserServiceThatStoresLocalIranianNumbers(Status.Code rejection) {
        user.canonicalPhoneRejection = Status.fromCode(rejection);
        user.login = user.login.toBuilder().setUser(user.account.toBuilder()
                .setPhone("09111111111").setPhoneVerified(true)).build();

        var result = client.getLoginInfoByPhone("+989111111111");

        assertThat(result.user().phone()).isEqualTo("09111111111");
        assertThat(user.requests).extracting(request -> ((GetUserLoginInfoByPhoneRequest) request).getPhone())
                .containsExactly("+989111111111", "09111111111");
    }

    @ParameterizedTest
    @CsvSource({"UNAVAILABLE", "DEADLINE_EXCEEDED", "PERMISSION_DENIED", "UNAUTHENTICATED"})
    void phoneLookupDoesNotFallBackOnTransportOrAuthorizationFailures(Status.Code failure) {
        user.failure = Status.fromCode(failure);

        assertThatThrownBy(() -> client.getLoginInfoByPhone("+989111111111"))
                .isInstanceOf(UserClientException.class);
        assertThat(user.requests).hasSize(1);
    }

    @Test
    void internationalPhoneLookupDoesNotTryAnIranianAlias() {
        user.failure = Status.NOT_FOUND;

        assertThatThrownBy(() -> client.getLoginInfoByPhone("+447700900123"))
                .isInstanceOf(UserClientException.class);
        assertThat(user.requests).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void preservesTwoFactorEnrollmentInEveryAccountBearingRpc(boolean enabled) {
        user.account = user.account.toBuilder().setTwoFactorEnabled(enabled).build();
        user.login = user.login.toBuilder().setUser(user.account).build();

        assertThat(client.getLoginInfoByEmail("user@example.com").user().twoFactorEnabled()).isEqualTo(enabled);
        assertThat(client.getLoginInfoByPhone("+989121234567").user().twoFactorEnabled()).isEqualTo(enabled);
        assertThat(client.getLoginInfoById(7).user().twoFactorEnabled()).isEqualTo(enabled);
        assertThat(client.getUserById(7).twoFactorEnabled()).isEqualTo(enabled);
        assertThat(client.createUser(new CreateUserCommand("user@example.com", null, null, null, "hash"))
                .twoFactorEnabled()).isEqualTo(enabled);
    }

    @Test
    void absentProtoBooleanDefaultsToTwoFactorDisabled() {
        user.account = user.account.toBuilder().clearTwoFactorEnabled().build();
        user.login = user.login.toBuilder().setUser(user.account).build();
        assertThat(client.getLoginInfoById(7).user().twoFactorEnabled()).isFalse();
        assertThat(client.getUserById(7).twoFactorEnabled()).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"NOT_FOUND,NOT_FOUND", "ALREADY_EXISTS,ALREADY_EXISTS", "INVALID_ARGUMENT,INVALID_ARGUMENT",
            "ABORTED,CONFLICT", "UNAVAILABLE,UNAVAILABLE", "DEADLINE_EXCEEDED,TIMEOUT",
            "PERMISSION_DENIED,PERMISSION_DENIED", "UNAUTHENTICATED,UNAUTHENTICATED",
            "CANCELLED,CANCELLED", "RESOURCE_EXHAUSTED,RESOURCE_EXHAUSTED",
            "FAILED_PRECONDITION,FAILED_PRECONDITION", "UNKNOWN,INTERNAL"})
    void mapsErrorsWithoutLeakingRemoteDescriptions(Status.Code remote, UserClientException.Code expected) {
        user.failure = Status.fromCode(remote).withDescription("secret password hash");
        assertThatThrownBy(() -> client.getUserById(7)).isInstanceOfSatisfying(UserClientException.class, e -> {
            assertThat(e.getCode()).isEqualTo(expected);
            assertThat(e.getMessage()).doesNotContain("secret");
            assertThat(e.getCause()).isNull();
        });
    }

    @Test
    void doesNotRetryFailedMutations() {
        user.failure = Status.UNAVAILABLE;
        assertThatThrownBy(() -> client.createUser(new CreateUserCommand("user@example.com", null, null, null, "hash")))
                .isInstanceOf(UserClientException.class);
        assertThat(user.requests).hasSize(1);
        assertThatThrownBy(() -> client.changeUserPassword(new ChangePasswordCommand(7, "hash", 3)))
                .isInstanceOf(UserClientException.class);
        assertThat(user.requests).hasSize(2);
    }

    @Test
    void deadlineBoundsCallAndIsRenewedForTheNextCall() {
        client.getUserById(7); // Establish transport before exercising a short deadline.
        properties.getUserGrpc().setTimeoutMs(150);
        client = new UserGrpcClient(UserServiceGrpc.newBlockingStub(channel), properties);
        user.neverRespond = true;
        assertThatThrownBy(() -> client.getUserById(7)).isInstanceOfSatisfying(UserClientException.class,
                e -> assertThat(e.getCode()).isEqualTo(UserClientException.Code.TIMEOUT));
        user.neverRespond = false;
        assertThat(client.getUserById(7).userId()).isEqualTo(7);
        assertThat(user.deadlines).allMatch(value -> value > 0);
    }

    @Test
    void invalidCommandsDoNotReachTheServer() {
        assertThatThrownBy(() -> client.getUserById(0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.getLoginInfoByEmail(" ")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.checkPhoneExists("09121234567")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.createUser(new CreateUserCommand(null, null, null, null, "hash")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.createUser(new CreateUserCommand("user@example.com", null, null, null, "")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.changeUserPassword(new ChangePasswordCommand(7, "", 3)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> client.changeUserPassword(new ChangePasswordCommand(7, "hash", 0)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(user.requests).isEmpty();
    }

    @Test
    void rejectsIncompleteResponsesAndPreservesUnknownAccountStatus() {
        user.login = UserLoginInfoResponse.getDefaultInstance();
        assertThatThrownBy(() -> client.getLoginInfoById(7)).isInstanceOfSatisfying(UserClientException.class,
                e -> assertThat(e.getCode()).isEqualTo(UserClientException.Code.INVALID_RESPONSE));
        user.account = user.account.toBuilder().setStatusValue(999).build();
        assertThat(client.getUserById(7).status()).isEqualTo(UserAccount.AccountStatus.UNKNOWN);
        user.account = UserAuthInfo.getDefaultInstance();
        assertThatThrownBy(() -> client.getUserById(7)).isInstanceOf(UserClientException.class);
    }

    @Test
    void invitationRpcTransfersCanonicalBindingAndExactlyOneProof() {
        var invite = client.validateAthleteInvitation("A2CD5");
        assertThat(invite.email()).isEqualTo("user@example.com");
        assertThat(invite.expiresAtMillis()).isEqualTo(2_000_000_000_123L);
        assertThat(user.requests.getFirst()).isEqualTo(ValidateAthleteInvitationRequest.newBuilder()
                .setCode("A2CD5").build());
        var create = new InvitationCompletion("once", "encoded", null, null);
        assertThat(client.completeAthleteInvitation(invite, create).accountCreated()).isTrue();
        var first = (CompleteAthleteInvitationRequest) user.requests.get(1);
        assertThat(first).isEqualTo(CompleteAthleteInvitationRequest.newBuilder().setInvitationId(17)
                .setGeneration(2).setEmail("user@example.com").setCompletionId("once").setNewPasswordHash("encoded").build());
        user.completed = user.completed.toBuilder().setAccountCreated(false).build();
        var link = new InvitationCompletion("link", null, 7L, 3L);
        assertThat(client.completeAthleteInvitation(invite, link)).isEqualTo(new InvitationCompletion.Result(7, 42, false));
        var second = (CompleteAthleteInvitationRequest) user.requests.get(2);
        assertThat(second.hasNewPasswordHash()).isFalse();
        assertThat(second.getExistingAccount().getUserId()).isEqualTo(7);
        assertThat(second.getExistingAccount().getCredentialVersion()).isEqualTo(3);
        assertThatThrownBy(() -> new InvitationCompletion("both", "hash", 7L, 3L)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void codeOnlyLookupRejectsMissingOrInvalidRecipient() {
        for (String email : List.of("", "invalid", "user@example", "+989123456789", " USER@example.com ")) {
            user.invite = user.invite.toBuilder().setEmail(email).build();
            assertThatThrownBy(() -> client.validateAthleteInvitation("A2CD5"))
                    .isInstanceOfSatisfying(UserClientException.class,
                            e -> assertThat(e.getCode()).isEqualTo(UserClientException.Code.INVALID_RESPONSE));
        }
    }

    @Test
    void rejectsUnboundOrInconsistentInvitationResponses() {
        var invite = client.validateAthleteInvitation("user@example.com", "A2CD5");
        assertThatThrownBy(() -> client.validateAthleteInvitation("other@example.com", "A2CD5"))
                .isInstanceOf(UserClientException.class);
        user.invite = user.invite.toBuilder().clearGeneration().build();
        assertThatThrownBy(() -> client.validateAthleteInvitation("user@example.com", "A2CD5"))
                .isInstanceOf(UserClientException.class);
        var link = new InvitationCompletion("link", null, 7L, 3L);
        assertThatThrownBy(() -> client.completeAthleteInvitation(invite, link)).isInstanceOf(UserClientException.class);
        user.completed = user.completed.toBuilder().setAccountCreated(false).setUserId(8).build();
        assertThatThrownBy(() -> client.completeAthleteInvitation(invite, link)).isInstanceOf(UserClientException.class);
        user.completed = user.completed.toBuilder().setUserId(7).setAthleteId(43).build();
        assertThatThrownBy(() -> client.completeAthleteInvitation(invite, link)).isInstanceOf(UserClientException.class);
    }

    private static class FakeUser extends UserServiceGrpc.UserServiceImplBase {
        final List<Object> requests = new CopyOnWriteArrayList<>();
        final List<Long> deadlines = new CopyOnWriteArrayList<>();
        volatile Status failure;
        volatile Status canonicalPhoneRejection;
        volatile boolean neverRespond;
        volatile UserAuthInfo account = UserAuthInfo.newBuilder().setUserId(7).setCredentialVersion(3)
                .setEmail("user@example.com").setEmailVerified(true).addRoles("USER")
                .setStatus(UserStatus.USER_STATUS_ACTIVE).setCredentialsExpired(true).build();
        volatile UserLoginInfoResponse login = UserLoginInfoResponse.newBuilder().setUser(account)
                .setPasswordHash("encoded-hash").build();

        volatile ValidateAthleteInvitationResponse invite = ValidateAthleteInvitationResponse.newBuilder()
                .setInvitationId(17).setGeneration(2).setAthleteId(42).setEmail("user@example.com")
                .setExpiresAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(2_000_000_000L).setNanos(123456789)).build();
        volatile CompleteAthleteInvitationResponse completed = CompleteAthleteInvitationResponse.newBuilder()
                .setUserId(7).setAthleteId(42).setAccountCreated(true).build();

        @Override public void validateAthleteInvitation(ValidateAthleteInvitationRequest request,
                                                       StreamObserver<ValidateAthleteInvitationResponse> observer) {
            respond(request, invite, observer);
        }

        @Override public void completeAthleteInvitation(CompleteAthleteInvitationRequest request,
                                                       StreamObserver<CompleteAthleteInvitationResponse> observer) {
            respond(request, completed, observer);
        }

        private <T> void respond(Object request, T response, StreamObserver<T> observer) {
            requests.add(request);
            deadlines.add(Context.current().getDeadline().timeRemaining(TimeUnit.NANOSECONDS));
            if (neverRespond) return;
            if (failure != null) { observer.onError(failure.asRuntimeException()); return; }
            if (canonicalPhoneRejection != null && request instanceof GetUserLoginInfoByPhoneRequest phone
                    && phone.getPhone().startsWith("+98")) {
                observer.onError(canonicalPhoneRejection.asRuntimeException());
                return;
            }
            observer.onNext(response);
            observer.onCompleted();
        }
        @Override public void getUserLoginInfoByEmail(GetUserLoginInfoByEmailRequest r, StreamObserver<UserLoginInfoResponse> o) { respond(r, login, o); }
        @Override public void getUserLoginInfoByPhone(GetUserLoginInfoByPhoneRequest r, StreamObserver<UserLoginInfoResponse> o) { respond(r, login, o); }
        @Override public void getUserLoginInfoById(GetUserLoginInfoByIdRequest r, StreamObserver<UserLoginInfoResponse> o) { respond(r, login, o); }
        @Override public void getUserById(GetUserByIdRequest r, StreamObserver<UserAuthInfo> o) { respond(r, account, o); }
        @Override public void checkEmailExists(CheckEmailExistsRequest r, StreamObserver<ExistsResponse> o) { respond(r, ExistsResponse.newBuilder().setExists(true).build(), o); }
        @Override public void checkPhoneExists(CheckPhoneExistsRequest r, StreamObserver<ExistsResponse> o) { respond(r, ExistsResponse.getDefaultInstance(), o); }
        @Override public void createUser(CreateUserRequest r, StreamObserver<CreateUserResponse> o) { respond(r, CreateUserResponse.newBuilder().setUser(account).build(), o); }
        @Override public void changeUserPassword(ChangeUserPasswordRequest r, StreamObserver<ChangeUserPasswordResponse> o) { respond(r, ChangeUserPasswordResponse.newBuilder().setCredentialVersion(4).build(), o); }
    }
}
