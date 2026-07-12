package com.mikkytrionze.infrastructure.jwt;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SecurityException;
import lombok.extern.slf4j.Slf4j;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

@Slf4j
public class JwtUtil {

    private final SecretKey secretKey;
    private final long expirationMs;
    private final long refreshExpirationMs;

    public JwtUtil(JwtProperties props) {
        this(props.getSecret(), props.getExpiration(), props.getRefreshExpiration());
    }

    public JwtUtil(String secret, long expirationMs, long refreshExpirationMs) {
        this.secretKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
        this.refreshExpirationMs = refreshExpirationMs;
    }

    public String generateToken(String subject) {
        return generateToken(subject, expirationMs, "access", Map.of());
    }

    public String generateToken(String subject, String tokenType) {
        return generateToken(subject, tokenType.equals("refresh") ? refreshExpirationMs : expirationMs, tokenType, Map.of());
    }

    public String generateToken(String subject, long ttlMs, String tokenType, Map<String, Object> extraClaims) {
        var builder = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(subject)
                .claim("type", tokenType)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + ttlMs))
                .signWith(secretKey);
        extraClaims.forEach(builder::claim);
        return builder.compact();
    }

    public boolean validate(String token) {
        try {
            Jwts.parser().verifyWith(secretKey).build().parseSignedClaims(token);
            return true;
        } catch (SecurityException e) {
            log.error("Invalid JWT signature: {}", e.getMessage());
        } catch (MalformedJwtException e) {
            log.error("Malformed JWT: {}", e.getMessage());
        } catch (ExpiredJwtException e) {
            log.error("Expired JWT: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            log.error("Unsupported JWT: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            log.error("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }

    public Claims getClaims(String token) {
        return Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public String getSubject(String token) {
        return getClaims(token).getSubject();
    }

    public String getTokenId(String token) {
        return getClaims(token).getId();
    }

    public <T> T getClaim(String token, String name, Class<T> type) {
        return getClaims(token).get(name, type);
    }

    public long getExpirationMs(String token) {
        return getClaims(token).getExpiration().getTime() - System.currentTimeMillis();
    }

    public Map<String, Object> getAllClaims(String token) {
        return getClaims(token);
    }
}
