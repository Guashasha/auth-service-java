package msvc.autenticacion.Services;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.crypto.SecretKey;
import lombok.Setter;
import msvc.autenticacion.Models.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

@Service
@Setter
public class JwtService {

    @Value("${jwt.secret:faRCn8kB2nvlHS/bzMCnXTmKX7SZekZFJVpoo3ehkPo=}")
    private String secret;

    @Value("${jwt.expiration:3600000}")
    private Long expiration;

    @Value("${jwt.refreshToken.expiration:7200000}")
    private Long refreshTokenExpiration;

    private SecretKey getSigningKey() {
        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateUserToken(
        User userData,
        String username,
        String photoUrl
    ) {
        return Jwts.builder()
            .subject(username)
            .claim("type", "USER")
            .claim("scopes", userData.getRoles())
            .claim("email", userData.getEmail())
            .claim("photoUrl", photoUrl)
            .issuedAt(new Date())
            .expiration(new Date(System.currentTimeMillis() + expiration))
            .signWith(getSigningKey())
            .compact();
    }

    public String generateM2MToken(String serviceId, List<String> scopes) {
        return Jwts.builder()
            .subject(serviceId)
            .claim("type", "SERVICE")
            .claim("scopes", scopes)
            .issuedAt(new Date())
            .expiration(new Date(System.currentTimeMillis() + expiration))
            .signWith(getSigningKey())
            .compact();
    }

    public String generateRefreshToken(String token) {
        String email = this.extractEmail(token);
        String username = this.extractSubject(token);
        String photoUrl = this.extractPhotoUrl(token);
        String jti = UUID.randomUUID().toString();

        String refreshToken = Jwts.builder()
            .subject(username)
            .claim("email", email)
            .claim("type", "REFRESH")
            .claim("photoUrl", photoUrl)
            .claim("jti", jti)
            .issuedAt(new Date())
            .expiration(
                new Date(System.currentTimeMillis() + refreshTokenExpiration)
            )
            .signWith(getSigningKey())
            .compact();

        return refreshToken;
    }

    public Claims validateToken(String token) {
        return Jwts.parser()
            .verifyWith(getSigningKey())
            .build()
            .parseSignedClaims(token)
            .getPayload();
    }

    public String extractSubject(String token) {
        return validateToken(token).getSubject();
    }

    public String extractType(String token) {
        return validateToken(token).get("type", String.class);
    }

    public String extractEmail(String token) {
        return validateToken(token).get("email", String.class);
    }

    public String extractPhotoUrl(String token) {
        return validateToken(token).get("photoUrl", String.class);
    }

    public List<SimpleGrantedAuthority> extractAuthorities(String token) {
        Claims claims = validateToken(token);
        List<String> scopes = claims.get("scopes", List.class);

        return scopes
            .stream()
            .map(scope -> {
                if (!scope.startsWith("ROLE")) {
                    scope = "SCOPE_" + scope;
                }
                return new SimpleGrantedAuthority(scope);
            })
            .collect(Collectors.toList());
    }
}
