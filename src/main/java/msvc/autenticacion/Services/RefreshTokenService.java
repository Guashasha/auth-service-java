package msvc.autenticacion.Services;

import io.jsonwebtoken.JwtException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.Base64;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import msvc.autenticacion.Models.RefreshToken;
import msvc.autenticacion.Repositories.IRefreshTokenRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

@Service
@Slf4j
@Setter
public class RefreshTokenService {

    @Autowired
    private JwtService jwtService;

    @Autowired
    private IRefreshTokenRepository refreshTokenRepository;

    @Value("${jwt.refreshToken.expiration}")
    private Long refreshTokenExpiration = 7200000L;

    public RefreshToken validateAndRevoke(String refreshToken)
        throws JwtException, BadCredentialsException {
        if (!jwtService.extractType(refreshToken).equals("REFRESH")) {
            throw new BadCredentialsException(
                "El token no es del tipo refresh"
            );
        }

        String tokenHash = hashToken(refreshToken);

        RefreshToken token = refreshTokenRepository
            .findByTokenHash(tokenHash)
            .orElseThrow(() ->
                new BadCredentialsException("El token no existe")
            );

        if (token.isRevoked()) {
            throw new BadCredentialsException(
                "El token fue revocado anteriormente"
            );
        }

        if (token.getExpiryDate().isBefore(LocalDateTime.now())) {
            throw new JwtException("Refresh token expirado");
        }

        token.setRevoked(true);
        token.setRevokedAt(LocalDateTime.now());
        token.setRevokedReason("REFRESH");

        return refreshTokenRepository.save(token);
    }

    public void saveRefreshToken(String username, String refreshToken) {
        if (!jwtService.extractType(refreshToken).equals("REFRESH")) {
            throw new BadCredentialsException(
                "El token no es del tipo refresh"
            );
        }

        String tokenHash = hashToken(refreshToken);

        if (refreshTokenRepository.findByTokenHash(tokenHash).isPresent()) {
            throw new DuplicateKeyException("El token ya está guardado");
        }

        RefreshToken entity = new RefreshToken();
        entity.setUsername(username);
        entity.setTokenHash(tokenHash);
        entity.setCreatedAt(LocalDateTime.now());
        entity.setExpiryDate(
            LocalDateTime.now().plusHours(
                refreshTokenExpiration / 60 / 60 / 1000
            )
        );

        refreshTokenRepository.save(entity);
    }

    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));

            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Error al hashear token", e);
        }
    }
}
