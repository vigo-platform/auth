package ir.vigoapp.auth.model.invitation;

import ir.vigoapp.auth.client.user.model.AthleteInvitation;
import ir.vigoapp.auth.client.user.model.InvitationCompletion;
import ir.vigoapp.auth.dto.invitation.InvitationDtos.NextStep;

/** Single Redis snapshot. Exchanging a challenge removes both codes; a committed result drops the proof. */
public record InvitationSession(AthleteInvitation invitation, long expiresAt, Challenge challenge, Grant grant) {
    public record Challenge(String invitationCode, String otp, long otpExpiresAt, int attempts) {
        @Override public String toString() { return "Challenge[REDACTED]"; }
    }

    public record Grant(String tokenHash, NextStep nextStep, InvitationCompletion proof, long claimUntil,
                        InvitationCompletion.Result result) {
        @Override public String toString() { return "Grant[REDACTED]"; }
    }

    public InvitationSession failedAttempt() {
        var next = new Challenge(challenge.invitationCode(), challenge.otp(), challenge.otpExpiresAt(), challenge.attempts() + 1);
        return new InvitationSession(invitation, expiresAt, next, null);
    }

    public InvitationSession verified(String tokenHash, NextStep step, long expiry) {
        return new InvitationSession(invitation, expiry, null, new Grant(tokenHash, step, null, 0, null));
    }

    public InvitationSession claim(InvitationCompletion proof, long until) {
        return new InvitationSession(invitation, expiresAt, null,
                new Grant(grant.tokenHash(), grant.nextStep(), proof, until, null));
    }

    public InvitationSession completed(InvitationCompletion.Result result) {
        return new InvitationSession(invitation, expiresAt, null,
                new Grant(grant.tokenHash(), grant.nextStep(), null, 0, result));
    }

    @Override public String toString() { return "InvitationSession[REDACTED]"; }
}
