package ir.vigoapp.auth.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ir.vigoapp.auth.client.user.UserGrpcClient;
import ir.vigoapp.auth.client.user.exception.UserClientException;
import ir.vigoapp.auth.client.user.model.*;
import ir.vigoapp.auth.config.ApplicationProperties;
import ir.vigoapp.auth.config.AuthProperties;
import ir.vigoapp.auth.controller.AthleteInvitationController;
import ir.vigoapp.auth.controller.AuthRequestAdvice;
import ir.vigoapp.auth.dto.ClientInfo;
import ir.vigoapp.auth.dto.invitation.InvitationDtos.*;
import ir.vigoapp.auth.dto.setting.AuthSettingDto;
import ir.vigoapp.auth.exception.AuthException;
import ir.vigoapp.auth.exception.GlobalExceptionHandler;
import ir.vigoapp.auth.model.OtpChannel;
import ir.vigoapp.auth.repository.invitation.InvitationSessionRepository;
import ir.vigoapp.auth.security.SecureTokens;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockMakers;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.MediaType;
import org.springframework.kafka.core.KafkaOperations;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

import static ir.vigoapp.auth.controller.AthleteInvitationController.PATH;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class AthleteInvitationServiceTest {
    private static final String EMAIL = "athlete@example.test";
    private static final String PASSWORD = "password-1";
    private static final StartRequest START = new StartRequest("abc12");
    private static final ClientInfo CLIENT = new ClientInfo("127.0.0.1", "test", null);
    private static final InvitationCompletion.Result CREATED = new InvitationCompletion.Result(7, 42, true);
    private static final InvitationCompletion.Result LINKED = new InvitationCompletion.Result(7, 42, false);
    private final Instant start = Instant.parse("2026-12-01T10:00:00Z");
    private final AtomicReference<Instant> now = new AtomicReference<>(start);
    private final AthleteInvitation invite = new AthleteInvitation(11, 42, 3, EMAIL, start.plusSeconds(1800).toEpochMilli());
    private final UserGrpcClient users = classMock(UserGrpcClient.class);
    private final AuthProtectionService protection = classMock(AuthProtectionService.class);
    private final AuthSettingService settings = classMock(AuthSettingService.class);
    private final AuthSettingDto enabled = AuthSettingDto.builder().registerEnabled(true).emailNotificationEnabled(true)
            .loginEnabled(true).defaultOtpChannel(OtpChannel.EMAIL).build();
    private final BCryptPasswordEncoder passwords = new BCryptPasswordEncoder(4);
    private final ObjectMapper json = new ObjectMapper();
    private final MemoryRedis redis = new MemoryRedis();
    private final AtomicReference<JsonNode> delivery = new AtomicReference<>();
    private final KafkaOperations<String, byte[]> kafka = mock(KafkaOperations.class);
    private AthleteInvitationService service;
    private InvitationSessionRepository sessions;
    private MockMvc mvc;

    @BeforeEach
    void setup() {
        var clock = classMock(Clock.class);
        when(clock.instant()).thenAnswer(i -> now.get());
        var properties = new AuthProperties();
        properties.setOtpSecret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        var tokens = new SecureTokens(properties);
        sessions = new InvitationSessionRepository(redis, json, tokens, clock);
        when(protection.identifierKey(EMAIL)).thenReturn("identifier:" + EMAIL);
        when(protection.accountKey(7)).thenReturn("account:7");
        when(settings.getCurrent()).thenReturn(enabled);
        when(users.validateAthleteInvitation("ABC12")).thenReturn(invite);
        when(users.validateAthleteInvitation(EMAIL, "ABC12")).thenReturn(invite);
        when(users.completeAthleteInvitation(eq(invite), any())).thenReturn(CREATED);
        when(kafka.send(eq("notification.commands"), anyString(), any(byte[].class))).thenAnswer(i -> {
            delivery.set(json.readTree((byte[]) i.getArgument(2)).get("data"));
            return CompletableFuture.completedFuture(null);
        });
        service = new AthleteInvitationService(new AuthPolicyService(settings), protection, users, sessions,
                new NotificationService(kafka, json, clock), passwords, tokens, properties, new ApplicationProperties(), clock);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void httpFlowPublishesOtpAndReturnsOnlyTheConnection(boolean exists) throws Exception {
        mvc = MockMvcBuilders.standaloneSetup(new AthleteInvitationController(service))
                .setControllerAdvice(new GlobalExceptionHandler(), new AuthRequestAdvice()).build();
        when(users.checkEmailExists(EMAIL)).thenReturn(exists);
        when(users.completeAthleteInvitation(eq(invite), any())).thenReturn(exists ? LINKED : CREATED);
        if (exists) login(false);
        var challenge = postJson(PATH, Map.of("invitationCode", "abc12"), 200);
        assertThat(challenge.get("maskedEmail").asText()).isEqualTo("a***@example.test");
        assertThat(challenge.get("otpExpiresAt").asText()).isEqualTo(start.plusSeconds(300).toString());
        String id = challenge.get("sessionId").asText();
        String path = PATH + "/" + id;
        assertThat(delivery.get().at("/recipient/destination").asText()).isEqualTo(EMAIL);
        verify(users).validateAthleteInvitation("ABC12");
        verify(protection).reserveIdentifierCooldown("identifier:" + EMAIL);
        assertThat(delivery.get().get("template_id").asText()).isEqualTo("auth.registration_otp.email.v1");
        assertThat(delivery.get().toString()).doesNotContain(id, "ABC12");
        String old = otp();
        assertThat(postJson(path + "/resend-otp", Map.of(), 200).get("sessionId").asText()).isEqualTo(id);
        assertThat(otp()).isNotEqualTo(old);
        rejects("INVALID_OTP", () -> service.verify(id, old, CLIENT));
        var verified = postJson(path + "/verify-otp", Map.of("otp", otp()), 200);
        assertThat(verified.get("nextStep").asText()).isEqualTo(exists ? "ENTER_PASSWORD" : "SET_PASSWORD");
        assertThat(verified.get("expiresIn").asInt()).isEqualTo(900);
        String token = verified.get("registrationToken").asText();
        assertThat(redis.entries.toString()).doesNotContain(token, "ABC12", id);
        verify(users, never()).completeAthleteInvitation(any(), any());
        String url = path + "/complete-registration";
        postJson(url, Map.of("registrationToken", token, "password", PASSWORD, "firstName", "forged"), 400);
        postJson(url, Map.of("registrationToken", token, "password", exists ? "wrong" : "short"), exists ? 401 : 400);
        verify(users, never()).completeAthleteInvitation(any(), any());
        var result = postJson(url, Map.of("registrationToken", token, "password", PASSWORD), exists ? 200 : 201);
        assertThat(result).isEqualTo(json.valueToTree(Map.of("userId", 7, "athleteId", 42, "status", "CONNECTED",
                "invitationStatus", "ACCEPTED")));
        var proof = ArgumentCaptor.forClass(InvitationCompletion.class);
        verify(users).completeAthleteInvitation(eq(invite), proof.capture());
        if (exists) {
            assertThat(proof.getValue().newPasswordHash()).isNull();
            assertThat(proof.getValue().userId()).isEqualTo(7);
            assertThat(proof.getValue().credentialVersion()).isEqualTo(4);
            verify(protection).failed("identifier:" + EMAIL, 7L);
        } else {
            assertThat(passwords.matches(PASSWORD, proof.getValue().newPasswordHash())).isTrue();
            assertThat(proof.getValue().userId()).isNull();
            login(false);
        }
        assertThat(redis.entries.toString()).doesNotContain(PASSWORD, "$2a$", token);
        assertThat(postJson(url, Map.of("registrationToken", token, "password", PASSWORD), exists ? 200 : 201)).isEqualTo(result);
        postJson(url, Map.of("registrationToken", token, "password", "incorrect"), 401);
        verify(users, times(1)).completeAthleteInvitation(any(), any());
        verify(users, never()).changeUserPassword(any());
        verify(users, never()).createUser(any());
    }

    @Test
    void invalidInputAndSessionIdsDoNotReachUser() throws Exception {
        mvc = MockMvcBuilders.standaloneSetup(new AthleteInvitationController(service))
                .setControllerAdvice(new GlobalExceptionHandler(), new AuthRequestAdvice()).build();
        postJson(PATH, Map.of("invitationCode", "abc!2"), 400);
        postJson(PATH, Map.of("invitationCode", "123456"), 400);
        postJson(PATH, Map.of(), 400);
        postJson(PATH, Map.of("email", EMAIL), 400);
        postJson(PATH + "/bad/verify-otp", Map.of("otp", "123456"), 400);
        postJson(PATH + "/" + "A".repeat(43) + "/verify-otp", Map.of("otp", "12345"), 400);
        verifyNoInteractions(users, kafka);
    }

    @Test
    void legacyEmailCannotOverrideInvitationRecipient() throws Exception {
        mvc = MockMvcBuilders.standaloneSetup(new AthleteInvitationController(service))
                .setControllerAdvice(new GlobalExceptionHandler(), new AuthRequestAdvice()).build();
        var challenge = postJson(PATH, Map.of("email", "attacker@example.test", "code", "abc12"), 200);
        assertThat(challenge.get("maskedEmail").asText()).isEqualTo("a***@example.test");
        assertThat(delivery.get().at("/recipient/destination").asText()).isEqualTo(EMAIL);
        verify(users).validateAthleteInvitation("ABC12");
        verifyNoMoreInteractions(users);
        verify(protection).reserveIdentifierCooldown("identifier:" + EMAIL);
    }

    @Test
    void challengesAndGrantsCannotCrossSessionsOrBeReused() {
        String a = begin();
        String code = otp();
        String b = begin();
        var grant = service.verify(a, code, CLIENT);
        rejects("INVALID_OTP", () -> service.verify(a, code, CLIENT));
        rejects("INVALID_OTP", () -> service.resend(a, CLIENT));
        var other = service.verify(b, otp(), CLIENT);
        rejects("INVALID_REGISTRATION_TOKEN", () -> finish(b, grant));
        rejects("INVALID_REGISTRATION_TOKEN", () -> finish(a, other));
        rejects("INVALID_REGISTRATION_TOKEN", () -> finish("R".repeat(43), grant));
        assertThat(redis.entries.keySet()).allMatch(k -> k.startsWith("auth:athlete-invitation:session:"));
        now.set(start.plusSeconds(900));
        rejects("INVALID_REGISTRATION_TOKEN", () -> finish(a, grant));
        verify(users, never()).completeAthleteInvitation(any(), any());
    }

    @Test
    void expiresOtpAllowsResendAndExhaustsAttemptBudget() {
        String id = begin();
        now.set(start.plusSeconds(300));
        rejects("INVALID_OTP", () -> service.verify(id, otp(), CLIENT));
        service.resend(id, CLIENT);
        String valid = otp();
        String wrong = valid.equals("000000") ? "000001" : "000000";
        for (int i = 0; i < 3; i++) rejects("INVALID_OTP", () -> service.verify(id, wrong, CLIENT));
        rejects("INVALID_OTP", () -> service.verify(id, valid, CLIENT));
        assertThat(redis.entries).isEmpty();
        verify(protection, times(3)).failed("identifier:" + EMAIL, null);
        verify(users, never()).checkEmailExists(anyString());
    }

    @Test
    void revokedOrReissuedCodeCannotIssueOrRefreshProof() {
        String id = begin();
        when(users.validateAthleteInvitation(EMAIL, "ABC12")).thenReturn(new AthleteInvitation(11, 42, 4, EMAIL, invite.expiresAtMillis()));
        rejects("INVALID_INVITATION", () -> service.resend(id, CLIENT));
        rejects("INVALID_INVITATION", () -> service.verify(id, otp(), CLIENT));
        when(users.validateAthleteInvitation("ABC12")).thenThrow(remote(UserClientException.Code.NOT_FOUND));
        rejects("INVALID_INVITATION", this::begin);
        verify(kafka, times(1)).send(anyString(), anyString(), any(byte[].class));
        verify(users, never()).checkEmailExists(anyString());
    }

    @Test
    void otpAndUnclaimedCompletionCannotOutliveTheInvitation() {
        var nearExpiry = new AthleteInvitation(11, 42, 3, EMAIL, start.plusSeconds(5).toEpochMilli());
        when(users.validateAthleteInvitation("ABC12")).thenReturn(nearExpiry);
        when(users.validateAthleteInvitation(EMAIL, "ABC12")).thenReturn(nearExpiry);
        var challenge = service.start(START, CLIENT);
        assertThat(challenge.otpExpiresAt()).isEqualTo(start.plusSeconds(5));
        String id = challenge.sessionId();
        var grant = service.verify(id, otp(), CLIENT);
        now.set(start.plusSeconds(5));
        rejects("INVALID_INVITATION", () -> finish(id, grant));
        rejects("INVALID_INVITATION", this::begin);
        verify(users, never()).completeAthleteInvitation(any(), any());
    }

    @ParameterizedTest
    @EnumSource(value = UserClientException.Code.class, names = {"NOT_FOUND", "FAILED_PRECONDITION", "INVALID_ARGUMENT", "ALREADY_EXISTS", "CONFLICT"})
    void definitiveRejectionConsumesGrant(UserClientException.Code code) {
        String id = begin();
        var grant = service.verify(id, otp(), CLIENT);
        when(users.completeAthleteInvitation(eq(invite), any())).thenThrow(remote(code));
        rejects(code == UserClientException.Code.CONFLICT ? "INVALID_REGISTRATION_TOKEN" : "INVALID_INVITATION", () -> finish(id, grant));
        rejects("INVALID_REGISTRATION_TOKEN", () -> finish(id, grant));
        verify(users).completeAthleteInvitation(any(), any());
    }

    @Test
    void ambiguousCommitReusesSameSaltAndIdWithoutChangingAccountMode() {
        String id = begin();
        var grant = service.verify(id, otp(), CLIENT);
        when(users.completeAthleteInvitation(eq(invite), any())).thenThrow(remote(UserClientException.Code.TIMEOUT)).thenReturn(CREATED);
        assertThatThrownBy(() -> finish(id, grant)).isInstanceOf(UserClientException.class);
        when(users.checkEmailExists(EMAIL)).thenReturn(true);
        rejects("INVALID_CREDENTIALS", () -> service.complete(id, new CompleteRequest(grant.registrationToken(), "different"), CLIENT));
        assertThat(finish(id, grant)).isEqualTo(CREATED);
        var proofs = ArgumentCaptor.forClass(InvitationCompletion.class);
        verify(users, times(2)).completeAthleteInvitation(eq(invite), proofs.capture());
        assertThat(proofs.getAllValues().getFirst()).isEqualTo(proofs.getAllValues().getLast());
        verify(users, times(1)).checkEmailExists(EMAIL);
    }

    @Test
    void secondFactorMustMatchConfiguredVerifiedEmail() {
        when(users.checkEmailExists(EMAIL)).thenReturn(true);
        login(true);
        String id = begin();
        var grant = service.verify(id, otp(), CLIENT);
        when(settings.getCurrent()).thenReturn(enabled.toBuilder().defaultOtpChannel(OtpChannel.SMS).smsNotificationEnabled(true).build());
        rejects("INVALID_CREDENTIALS", () -> finish(id, grant));
        verify(users, never()).completeAthleteInvitation(any(), any());
        when(settings.getCurrent()).thenReturn(enabled);
        when(users.completeAthleteInvitation(eq(invite), any())).thenReturn(LINKED);
        assertThat(finish(id, grant)).isEqualTo(LINKED);
    }

    @Test
    void disabledRegistrationAndCooldownBlockSending() {
        when(settings.getCurrent()).thenReturn(enabled.toBuilder().registerEnabled(false).build());
        rejects("REGISTRATION_DISABLED", this::begin);
        when(settings.getCurrent()).thenReturn(enabled.toBuilder().emailNotificationEnabled(false).build());
        rejects("OTP_CHANNEL_DISABLED", this::begin);
        verifyNoInteractions(kafka, users);
        when(settings.getCurrent()).thenReturn(enabled);
        doThrow(new AuthException(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN", "", "", 60))
                .when(protection).reserveIdentifierCooldown("identifier:" + EMAIL);
        rejects("OTP_COOLDOWN", this::begin);
        verify(users).validateAthleteInvitation("ABC12");
        verifyNoMoreInteractions(users);
        verifyNoInteractions(kafka);
        assertThat(redis.entries).isEmpty();
    }

    @Test
    void failedPublicationDoesNotLeaveAnUndeliveredChallenge() {
        doReturn(CompletableFuture.failedFuture(new IllegalStateException())).when(kafka)
                .send(anyString(), anyString(), any(byte[].class));
        rejects("OTP_DELIVERY_UNAVAILABLE", this::begin);
        assertThat(redis.entries).isEmpty();
    }

    @Test
    void concurrentVerificationAndCompletionHaveOneWinner() throws Exception {
        String id = begin();
        var barrier = new CyclicBarrier(2);
        when(users.checkEmailExists(EMAIL)).thenAnswer(i -> { barrier.await(5, TimeUnit.SECONDS); return false; });
        try (var pool = Executors.newFixedThreadPool(2)) {
            Callable<VerifyResponse> verify = () -> {
                try { return service.verify(id, otp(), CLIENT); }
                catch (AuthException e) { assertThat(e.getCode()).isEqualTo("INVALID_OTP"); return null; }
            };
            var first = pool.submit(verify);
            var second = pool.submit(verify);
            var winners = java.util.stream.Stream.of(first.get(), second.get()).filter(java.util.Objects::nonNull).toList();
            assertThat(winners).hasSize(1);
            var grant = winners.getFirst();
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            when(users.completeAthleteInvitation(eq(invite), any())).thenAnswer(i -> {
                entered.countDown();
                assertThat(release.await(5, TimeUnit.SECONDS)).isTrue();
                return CREATED;
            });
            var winner = pool.submit(() -> finish(id, grant));
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            try { rejects("REGISTRATION_IN_PROGRESS", () -> finish(id, grant)); }
            finally { release.countDown(); }
            assertThat(winner.get()).isEqualTo(CREATED);
            verify(users).completeAthleteInvitation(any(), any());
        }
    }

    private void login(boolean twoFactor) {
        var account = UserAccount.builder().userId(7).email(EMAIL).emailVerified(true).credentialVersion(4)
                .roles(List.of("ATHLETE")).twoFactorEnabled(twoFactor).status(UserAccount.AccountStatus.ACTIVE).build();
        when(users.getLoginInfoByEmail(EMAIL)).thenReturn(new UserLoginInfo(account, passwords.encode(PASSWORD)));
    }

    private JsonNode postJson(String url, Object body, int expected) throws Exception {
        var response = mvc.perform(post(url).contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsBytes(body)))
                .andExpect(status().is(expected)).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse();
        return json.readTree(response.getContentAsByteArray()).get("data");
    }

    private static UserClientException remote(UserClientException.Code code) {
        return new UserClientException(code, "Invitation");
    }

    private static void rejects(String code, org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.getCode()).isEqualTo(code));
    }

    private String otp() { return delivery.get().at("/template_parameters/otp_code").asText(); }
    private String begin() { return service.start(START, CLIENT).sessionId(); }
    private InvitationCompletion.Result finish(String id, VerifyResponse verified) {
        return service.complete(id, new CompleteRequest(verified.registrationToken(), PASSWORD), CLIENT);
    }

    private static <T> T classMock(Class<T> type) {
        return mock(type, withSettings().mockMaker(MockMakers.SUBCLASS));
    }

    /** Exercise real repository encoding and optimistic transitions without a Redis server. */
    private static class MemoryRedis extends StringRedisTemplate {
        final Map<String, String> entries = new ConcurrentHashMap<>();
        final ValueOperations<String, String> values = mock(ValueOperations.class);

        MemoryRedis() {
            when(values.get(anyString())).thenAnswer(i -> entries.get(i.getArgument(0)));
            when(values.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                    .thenAnswer(i -> entries.putIfAbsent(i.getArgument(0), i.getArgument(1)) == null);
        }

        @Override public ValueOperations<String, String> opsForValue() { return values; }

        @Override public <T> T execute(RedisScript<T> script, List<String> keys, Object... args) {
            String key = keys.getFirst();
            boolean updated = args[1].equals("") ? entries.remove(key, args[0])
                    : entries.replace(key, (String) args[0], (String) args[1]);
            return script.getResultType().cast(updated ? 1L : 0L);
        }
    }
}
