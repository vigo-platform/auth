package ir.vigoapp.auth.repository.invitation;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import ir.vigoapp.auth.model.invitation.InvitationSession;
import ir.vigoapp.auth.security.SecureTokens;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Repository;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class InvitationSessionRepository {
    private static final DefaultRedisScript<Long> REPLACE = new DefaultRedisScript<>();
    static {
        REPLACE.setLocation(new ClassPathResource("redis/invitation/replace.lua"));
        REPLACE.setResultType(Long.class);
    }

    private final StringRedisTemplate redis;
    private final ObjectMapper json;
    private final SecureTokens tokens;
    private final Clock clock;

    public Optional<InvitationSession> find(String id) {
        String value = redis.opsForValue().get(key(id));
        if (value == null) return Optional.empty();
        try {
            var session = json.readValue(value, InvitationSession.class);
            return Optional.of(session).filter(s -> s.expiresAt() > clock.instant().toEpochMilli());
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Invalid invitation session");
        }
    }

    public boolean create(String id, InvitationSession session) {
        long ttl = session.expiresAt() - clock.instant().toEpochMilli();
        return ttl > 0 && Boolean.TRUE.equals(redis.opsForValue()
                .setIfAbsent(key(id), encode(session), Duration.ofMillis(ttl)));
    }

    /** Null replacement consumes just the observed snapshot. */
    public boolean replace(String id, InvitationSession previous, InvitationSession next) {
        long now = clock.instant().toEpochMilli();
        if (previous.expiresAt() <= now || (next != null && next.expiresAt() <= now)) return false;
        Long changed = redis.execute(REPLACE, List.of(key(id)), encode(previous),
                next == null ? "" : encode(next), next == null ? "" : Long.toString(next.expiresAt() - now));
        if (changed == null) throw new IllegalStateException("Missing Redis invitation transition result");
        return changed == 1;
    }

    private String key(String id) {
        return "auth:athlete-invitation:session:" + tokens.hash(id);
    }

    private String encode(InvitationSession session) {
        try {
            return json.writeValueAsString(session);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot serialize invitation session");
        }
    }
}
