package ir.vigoapp.auth.client.user.model;

public record AthleteInvitation(long invitationId, long athleteId, long generation, String email, long expiresAtMillis) {
    @Override public String toString() { return "AthleteInvitation[REDACTED]"; }
}
