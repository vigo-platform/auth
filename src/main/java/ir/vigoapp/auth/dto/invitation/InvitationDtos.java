package ir.vigoapp.auth.dto.invitation;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonAnySetter;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public final class InvitationDtos {
    private InvitationDtos() {}

    public record StartRequest(@NotBlank @Email @Size(max = 254) String email,
                               @NotBlank @Pattern(regexp = "[A-Za-z0-9]{5}") @JsonAlias("code") String invitationCode) {
        @Override public String toString() { return "StartRequest[REDACTED]"; }
    }

    public record VerifyRequest(@NotBlank @Pattern(regexp = "[0-9]{6}") String otp) {
        @Override public String toString() { return "VerifyRequest[REDACTED]"; }
    }

    public record CompleteRequest(@NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{43}") String registrationToken,
                                  @NotBlank @Size(max = 72) String password) {
        @JsonAnySetter
        public void rejectExtraField(String name, Object value) {
            throw new IllegalArgumentException("Unexpected registration field");
        }

        @Override public String toString() { return "CompleteRequest[REDACTED]"; }
    }

    public enum NextStep { SET_PASSWORD, ENTER_PASSWORD }

    public record ChallengeResponse(String sessionId, String maskedEmail, Instant otpExpiresAt) {
        @Override public String toString() { return "ChallengeResponse[REDACTED]"; }
    }

    public record VerifyResponse(String registrationToken, long expiresIn, NextStep nextStep) {
        @Override public String toString() { return "VerifyResponse[REDACTED]"; }
    }

    public record CompleteResponse(long athleteId, long userId, String status, String invitationStatus) {}
}
