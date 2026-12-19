package ir.vigoapp.auth.service;

import ir.vigoapp.auth.client.user.UserGrpcClient;
import ir.vigoapp.auth.client.user.exception.UserClientException;
import ir.vigoapp.auth.client.user.model.AthleteInvitation;
import ir.vigoapp.auth.client.user.model.InvitationCompletion;
import ir.vigoapp.auth.client.user.model.UserLoginInfo;
import ir.vigoapp.auth.config.ApplicationProperties;
import ir.vigoapp.auth.config.AuthProperties;
import ir.vigoapp.auth.dto.ClientInfo;
import ir.vigoapp.auth.dto.invitation.InvitationDtos.*;
import ir.vigoapp.auth.exception.AuthException;
import ir.vigoapp.auth.model.OtpChannel;
import ir.vigoapp.auth.model.invitation.InvitationSession;
import ir.vigoapp.auth.model.invitation.InvitationSession.Challenge;
import ir.vigoapp.auth.repository.invitation.InvitationSessionRepository;
import ir.vigoapp.auth.security.PasswordPolicy;
import ir.vigoapp.auth.security.SecureTokens;
import ir.vigoapp.auth.security.login.AccountEligibility;
import ir.vigoapp.auth.security.login.LoginIdentifier;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AthleteInvitationService {
    private static final Duration GRANT_TTL = Duration.ofMinutes(15);
    private final AuthPolicyService policy;
    private final AuthProtectionService protection;
    private final UserGrpcClient users;
    private final InvitationSessionRepository sessions;
    private final NotificationService notifications;
    private final PasswordEncoder passwords;
    private final SecureTokens tokens;
    private final AuthProperties properties;
    private final ApplicationProperties application;
    private final Clock clock;

    public ChallengeResponse start(StartRequest request, ClientInfo client) {
        checkRequest(client);
        String code = request.invitationCode().toUpperCase(Locale.ROOT);
        var invitation = validate(null, code);
        // Only User can resolve the recipient; never accept an email supplied by the caller.
        reserveDelivery(invitation.email());
        return issue(tokens.randomToken(), invitation, code, null);
    }

    public ChallengeResponse resend(String id, ClientInfo client) {
        checkRequest(client);
        var current = challenge(id);
        reserveDelivery(current.invitation().email());
        revalidate(current);
        return issue(id, current.invitation(), current.challenge().invitationCode(), current);
    }

    private ChallengeResponse issue(String id, AthleteInvitation invitation, String code, InvitationSession previous) {
        long now = now();
        long otpExpiry = Math.min(now + properties.getOtpTtl().toMillis(), invitation.expiresAtMillis());
        if (otpExpiry <= now) throw invalidInvitation();
        // Keep the session available for resend even if its first OTP expires.
        long expiry = Math.min(invitation.expiresAtMillis(), Math.max(otpExpiry, now + GRANT_TTL.toMillis()));
        String otp = tokens.otp();
        while (previous != null && previous.challenge().otp().equals(otp)) otp = tokens.otp();
        var next = new InvitationSession(invitation, expiry, new Challenge(code, otp, otpExpiry, 0), null);
        boolean saved = previous == null ? sessions.create(id, next) : sessions.replace(id, previous, next);
        if (!saved) throw AuthException.invalidOtp();
        var expiresAt = Instant.ofEpochMilli(otpExpiry);
        String email = invitation.email();
        try {
            policy.requireRegistrationOtpEnabled(OtpChannel.EMAIL);
            notifications.sendRegistrationOtp(OtpChannel.EMAIL, email, otp, expiresAt, OtpNotificationContext.current());
        } catch (RuntimeException failure) {
            // A late Kafka failure must not remove a newer code or an already verified proof.
            sessions.replace(id, next, previous);
            throw failure;
        }
        return new ChallengeResponse(id, email.charAt(0) + "***" + email.substring(email.indexOf('@')), expiresAt);
    }

    public VerifyResponse verify(String id, String otp, ClientInfo client) {
        checkRequest(client);
        var session = challenge(id);
        String email = session.invitation().email();
        String key = protection.identifierKey(email);
        protection.requireUnlocked(key);
        if (session.challenge().otpExpiresAt() <= now()) throw AuthException.invalidOtp();
        if (!session.challenge().otp().equals(otp)) {
            countFailure(id, session);
            protection.failed(key, null);
            throw AuthException.invalidOtp();
        }
        revalidate(session);
        NextStep step = users.checkEmailExists(email) ? NextStep.ENTER_PASSWORD : NextStep.SET_PASSWORD;
        policy.requireRegistrationOtpEnabled(OtpChannel.EMAIL);
        protection.requireUnlocked(key);
        String token = tokens.randomToken();
        long now = now();
        if (session.challenge().otpExpiresAt() <= now || !sessions.replace(id, session,
                session.verified(tokens.hash(token), step, now + GRANT_TTL.toMillis()))) {
            throw AuthException.invalidOtp();
        }
        return new VerifyResponse(token, GRANT_TTL.toSeconds(), step);
    }

    private void countFailure(String id, InvitationSession original) {
        var current = original;
        // Count concurrent misses against the same code, never against a replacement.
        while (current != null && current.challenge() != null
                && current.challenge().otp().equals(original.challenge().otp())) {
            var next = current.failedAttempt();
            if (sessions.replace(id, current, next.challenge().attempts() >= properties.getOtpMaxAttempts() ? null : next)) return;
            current = sessions.find(id).orElse(null);
        }
    }

    public InvitationCompletion.Result complete(String id, CompleteRequest request, ClientInfo client) {
        checkRequest(client);
        var session = sessions.find(id).orElseThrow(this::invalidToken);
        var grant = session.grant();
        if (grant == null || !grant.tokenHash().equals(tokens.hash(request.registrationToken()))) throw invalidToken();
        String email = session.invitation().email();
        String key = protection.identifierKey(email);
        protection.requireUnlocked(key);
        PasswordPolicy.requireBcryptLength(request.password());
        if (grant.result() != null) {
            // Reauthenticate a replay without retaining either password hash after commit.
            var account = authenticate(email, request.password());
            if (account.user().userId() != grant.result().userId()) throw invalidToken();
            return grant.result();
        }
        if (grant.claimUntil() > now()) throw busy();
        if (grant.proof() == null && session.invitation().expiresAtMillis() <= now()) throw invalidInvitation();
        var proof = proof(session, request.password());
        protection.requireUnlocked(key);
        policy.requireRegistrationOtpEnabled(OtpChannel.EMAIL);
        if (session.expiresAt() <= now()) throw invalidToken();
        // Persist the original proof before the RPC. A crash or lost response permits only an identical retry.
        long lease = application.getUserGrpc().getTimeoutMs() + 5000;
        var claimed = session.claim(proof, now() + lease);
        if (!sessions.replace(id, session, claimed)) throw busy();
        InvitationCompletion.Result result;
        try {
            result = users.completeAthleteInvitation(session.invitation(), proof);
        } catch (UserClientException e) {
            switch (e.getCode()) {
                case INVALID_ARGUMENT, NOT_FOUND, FAILED_PRECONDITION, ALREADY_EXISTS, CONFLICT -> {
                    sessions.replace(id, claimed, null);
                    if (e.getCode() == UserClientException.Code.CONFLICT) throw invalidToken();
                    throw invalidInvitation();
                }
                default -> {
                    sessions.replace(id, claimed, session.claim(proof, 0));
                    throw e;
                }
            }
        }
        sessions.replace(id, claimed, session.completed(result));
        protection.clearFailures(key, result.userId());
        return result;
    }

    private InvitationCompletion proof(InvitationSession session, String password) {
        var grant = session.grant();
        var pending = grant.proof();
        String email = session.invitation().email();
        if (grant.nextStep() == NextStep.SET_PASSWORD) {
            PasswordPolicy.validateNewPassword(password);
            if (pending == null) return new InvitationCompletion(UUID.randomUUID().toString(), passwords.encode(password), null, null);
            if (!passwords.matches(password, pending.newPasswordHash())) {
                protection.failed(protection.identifierKey(email), null);
                throw AuthException.invalidCredentials();
            }
            return pending;
        }
        var user = authenticate(email, password).user();
        if (pending == null) return new InvitationCompletion(UUID.randomUUID().toString(), null, user.userId(), user.credentialVersion());
        if (pending.userId() != user.userId() || pending.credentialVersion() != user.credentialVersion()) throw invalidToken();
        return pending;
    }

    private UserLoginInfo authenticate(String email, String password) {
        UserLoginInfo info;
        try {
            info = users.getLoginInfoByEmail(email);
        } catch (UserClientException e) {
            if (e.getCode() == UserClientException.Code.NOT_FOUND) throw invalidToken();
            throw e;
        }
        var user = info.user();
        if (!LoginIdentifier.matches(email, user.email()) || !AccountEligibility.canLogin(user)) throw AuthException.invalidCredentials();
        protection.requireUnlocked(protection.accountKey(user.userId()));
        // The verified invitation email may only satisfy a required second factor if it is the eligible channel.
        if ((user.twoFactorEnabled() || properties.isPasswordOtpRequired())
                && (policy.requireDefaultLoginOtpChannel() != OtpChannel.EMAIL
                || !AccountEligibility.canReceiveOtp(user, OtpChannel.EMAIL))) throw AuthException.invalidCredentials();
        boolean matches;
        try {
            matches = passwords.matches(password, info.passwordHash());
        } catch (IllegalArgumentException unsupportedHash) {
            matches = false;
        }
        if (!matches) {
            protection.failed(protection.identifierKey(email), user.userId());
            throw AuthException.invalidCredentials();
        }
        protection.requireUnlocked(protection.accountKey(user.userId()));
        return info;
    }

    private void checkRequest(ClientInfo client) {
        policy.requireRegistrationOtpEnabled(OtpChannel.EMAIL);
        protection.checkIp(client);
    }

    private void reserveDelivery(String email) {
        String key = protection.identifierKey(email);
        protection.requireUnlocked(key);
        protection.reserveIdentifierCooldown(key);
    }

    private InvitationSession challenge(String id) {
        return sessions.find(id).filter(s -> s.challenge() != null).orElseThrow(AuthException::invalidOtp);
    }

    private void revalidate(InvitationSession session) {
        var current = validate(session.invitation().email(), session.challenge().invitationCode());
        if (!current.equals(session.invitation())) throw invalidInvitation();
    }

    private AthleteInvitation validate(String email, String code) {
        try {
            var invitation = email == null
                    ? users.validateAthleteInvitation(code)
                    : users.validateAthleteInvitation(email, code);
            if (invitation.expiresAtMillis() <= now()) throw invalidInvitation();
            return invitation;
        } catch (UserClientException e) {
            throw switch (e.getCode()) {
                case INVALID_ARGUMENT, NOT_FOUND, FAILED_PRECONDITION -> invalidInvitation();
                default -> e;
            };
        }
    }

    private long now() { return clock.instant().toEpochMilli(); }

    private AuthException invalidInvitation() {
        return new AuthException(HttpStatus.CONFLICT, "INVALID_INVITATION",
                "Invitation is invalid or no longer available.", "دعوت‌نامه نامعتبر است یا دیگر قابل استفاده نیست.");
    }

    private AuthException invalidToken() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_REGISTRATION_TOKEN",
                "Please verify your email again.", "لطفاً ایمیل خود را دوباره تأیید کنید.");
    }

    private AuthException busy() {
        return new AuthException(HttpStatus.CONFLICT, "REGISTRATION_IN_PROGRESS",
                "Registration is in progress. Retry with the same details.", "ثبت‌نام در حال انجام است. با همان اطلاعات دوباره تلاش کنید.");
    }
}
