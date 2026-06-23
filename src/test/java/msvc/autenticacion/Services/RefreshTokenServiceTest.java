package msvc.autenticacion.Services;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.jsonwebtoken.JwtException;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import msvc.autenticacion.Models.RefreshToken;
import msvc.autenticacion.Models.Role;
import msvc.autenticacion.Models.User;
import msvc.autenticacion.Repositories.IRefreshTokenRepository;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestInstance.Lifecycle;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.test.context.ActiveProfiles;

@ExtendWith(MockitoExtension.class)
@ActiveProfiles("test")
@TestInstance(Lifecycle.PER_CLASS)
public class RefreshTokenServiceTest {

    @Mock
    IRefreshTokenRepository repository;

    @InjectMocks
    private RefreshTokenService refreshTokenService;

    private JwtService jwtService;

    private static String validAccessToken;
    private static String validRefreshToken;

    private static Role teacherRole = new Role("ROLE_DOCENTE");
    private static Role adminRole = new Role("ROLE_ADMIN");
    private static String name = "john";
    private static String firstSurname = "doe";
    private static String secondSurname = "doe";
    private static String gender = "m";
    private static Set<Role> roles = new HashSet<>();
    private static String email = "johndoe@mail.com";
    private static String photoUrl = "photoUrl.com";
    private static User user = new User();

    @BeforeAll
    void setUp() {
        jwtService = new JwtService();
        jwtService.setExpiration(3600000L);
        jwtService.setRefreshTokenExpiration(7200000L);
        jwtService.setSecret("long-secret-for-testing-asdfasdfasdf");

        refreshTokenService = new RefreshTokenService();
        refreshTokenService.setJwtService(jwtService);
        refreshTokenService.setRefreshTokenExpiration(7200000L);
        refreshTokenService.setRefreshTokenRepository(repository);

        roles.add(teacherRole);
        roles.add(adminRole);

        user.setEmail(email);
        user.setName(name);
        user.setFirstSurname(firstSurname);
        user.setSecondSurname(secondSurname);
        user.setGender(gender);
        user.setRoles(roles);

        validAccessToken = jwtService.generateUserToken(user, photoUrl);
        validRefreshToken = jwtService.generateRefreshToken(validAccessToken);
    }

    @Nested
    @DisplayName("Pruebas del método saveToken")
    class saveTokenTests {

        @Test
        @DisplayName("T-S15. Guardar un refresh token valido")
        void saveToken() {
            LocalDateTime now = LocalDateTime.now();
            RefreshToken refreshToken = new RefreshToken();
            refreshToken.setCreatedAt(now);
            refreshToken.setExpiryDate(now.plusHours(2));
            refreshToken.setUsername(name);
            refreshToken.setTokenHash(validRefreshToken);

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.empty()
            );
            when(repository.save(any(RefreshToken.class))).thenReturn(
                refreshToken
            );

            refreshTokenService.saveRefreshToken(name, validRefreshToken);

            verify(repository).save(any(RefreshToken.class));
        }

        @Test
        @DisplayName("T-S16. Intentar guardar un refresh token ya usado")
        void saveUsedToken() {
            String expectedMessage = "El token ya está guardado";

            LocalDateTime now = LocalDateTime.now();
            RefreshToken refreshToken = new RefreshToken();
            refreshToken.setCreatedAt(now);
            refreshToken.setExpiryDate(now.plusHours(2));
            refreshToken.setUsername(name);
            refreshToken.setTokenHash(validRefreshToken);

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.of(refreshToken)
            );

            assertThatThrownBy(() ->
                refreshTokenService.saveRefreshToken(name, validRefreshToken)
            )
                .isInstanceOf(DuplicateKeyException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByTokenHash(any(String.class));
        }

        @Test
        @DisplayName(
            "T-S17. Intentar guardar un token que no es de tipo refresh"
        )
        void saveAccessToken() {
            String expectedMessage = "El token no es del tipo refresh";

            assertThatThrownBy(() ->
                refreshTokenService.saveRefreshToken(name, validAccessToken)
            )
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining(expectedMessage);
        }
    }

    @Nested
    @DisplayName("Pruebas del método validateAndRevoke")
    class validateAndRevokeTests {

        @Test
        @DisplayName("T-S18. Validar y revocar en base de datos un token")
        void validateAndRevokeValidToken() {
            LocalDateTime now = LocalDateTime.now();
            RefreshToken refreshToken = new RefreshToken();
            refreshToken.setTokenHash(validRefreshToken);
            refreshToken.setCreatedAt(now);
            refreshToken.setExpiryDate(now.plusHours(2));
            refreshToken.setUsername(name);

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.of(refreshToken)
            );

            RefreshToken revokedRefreshToken = new RefreshToken();
            revokedRefreshToken.setTokenHash(validRefreshToken);
            revokedRefreshToken.setCreatedAt(now);
            revokedRefreshToken.setExpiryDate(now.plusHours(2));
            revokedRefreshToken.setUsername(name);
            revokedRefreshToken.setRevoked(true);
            revokedRefreshToken.setRevokedAt(LocalDateTime.now());
            revokedRefreshToken.setRevokedReason("REFRESH");

            when(repository.save(any(RefreshToken.class))).thenReturn(
                revokedRefreshToken
            );

            RefreshToken result = refreshTokenService.validateAndRevoke(
                validRefreshToken
            );

            verify(repository).findByTokenHash(any(String.class));
            verify(repository).save(any(RefreshToken.class));

            assertEquals(
                revokedRefreshToken.getTokenHash(),
                result.getTokenHash()
            );
            assertEquals(
                revokedRefreshToken.getRevokedAt(),
                result.getRevokedAt()
            );
            assertEquals(
                revokedRefreshToken.getRevokedReason(),
                result.getRevokedReason()
            );
        }

        @Test
        @DisplayName(
            "T-S19. Intentar validar un token que en base de datos se encuentra expirado"
        )
        void validateAndRevokeExpiredToken() {
            String expectedMessage = "Refresh token expirado";

            LocalDateTime now = LocalDateTime.now();
            RefreshToken expiredRefreshToken = new RefreshToken();
            expiredRefreshToken.setTokenHash(validRefreshToken);
            expiredRefreshToken.setCreatedAt(now.minusHours(2));
            expiredRefreshToken.setExpiryDate(now.minusHours(1));
            expiredRefreshToken.setUsername(name);

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.of(expiredRefreshToken)
            );

            assertThatThrownBy(() ->
                refreshTokenService.validateAndRevoke(validRefreshToken)
            )
                .isInstanceOf(JwtException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByTokenHash(any(String.class));
        }

        @Test
        @DisplayName(
            "T-S20. Intentar validar un token de acceso en lugar de un token de refrescado"
        )
        void validateAndRevokeAccessToken() {
            String expectedMessage = "El token no es del tipo refresh";

            assertThatThrownBy(() ->
                refreshTokenService.validateAndRevoke(validAccessToken)
            )
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName(
            "T-S21. Validar un token que no existe en la base de datos"
        )
        void validateAndRevokeNonExistentToken() {
            String expectedMessage = "El token no existe";

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.empty()
            );

            assertThatThrownBy(() ->
                refreshTokenService.validateAndRevoke(validRefreshToken)
            )
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByTokenHash(any(String.class));
        }

        @Test
        @DisplayName("T-S22. Validar un token que ya fue revocado")
        void validateAndRevokeRevokedToken() {
            String expectedMessage = "El token fue revocado anteriormente";

            RefreshToken revokedToken = new RefreshToken();
            revokedToken.setRevoked(true);
            revokedToken.setUsername("revocado");
            revokedToken.setRevokedReason("REFRESH");
            revokedToken.setRevokedAt(LocalDateTime.now());
            revokedToken.setCreatedAt(LocalDateTime.now().minusHours(2));
            revokedToken.setExpiryDate(LocalDateTime.now().plusMinutes(15));
            revokedToken.setTokenHash(validRefreshToken);

            when(repository.findByTokenHash(any(String.class))).thenReturn(
                Optional.of(revokedToken)
            );

            assertThatThrownBy(() ->
                refreshTokenService.validateAndRevoke(validRefreshToken)
            )
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByTokenHash(any(String.class));
        }
    }
}
