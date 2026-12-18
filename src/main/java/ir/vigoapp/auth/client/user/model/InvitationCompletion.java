package ir.vigoapp.auth.client.user.model;

/** Immutable account proof. Keep identical across retries, including the salt in a new password hash. */
public record InvitationCompletion(String completionId, String newPasswordHash, Long userId, Long credentialVersion) {
    public InvitationCompletion {
        boolean create = newPasswordHash != null && !newPasswordHash.isBlank() && userId == null && credentialVersion == null;
        boolean link = newPasswordHash == null && userId != null && userId > 0
                && credentialVersion != null && credentialVersion > 0;
        if (completionId == null || completionId.isBlank() || !(create || link)) {
            throw new IllegalArgumentException("Invalid invitation completion proof");
        }
    }

    @Override public String toString() { return "InvitationCompletion[REDACTED]"; }

    public record Result(long userId, long athleteId, boolean accountCreated) {}
}
