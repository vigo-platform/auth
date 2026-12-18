-- Compare the complete prior snapshot. Never overwrite a concurrent resend,
-- verifier, or completion owner, and never resurrect an expired session.
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if ARGV[2] == '' then return redis.call('DEL', KEYS[1]) end
redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
return 1
