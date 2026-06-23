package msvc.autenticacion.Services;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;
import msvc.autenticacion.Models.Role;
import msvc.autenticacion.Models.User;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestInstance.Lifecycle;
import org.springframework.test.context.ActiveProfiles;

@ActiveProfiles("test")
@TestInstance(Lifecycle.PER_CLASS)
public class JwtServiceTest {

    private JwtService jwtService;

    private static String expiredToken =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwcnVlYmEiLCJ0eXBlIjoiVVNFUiIsInJvbGVzIjpbIkRPQ0VOVEUiXSwiZW1haWwiOiJjYXNkMTIzMjExMjMiLCJpYXQiOjE3Nzk4MzQ1MDEsImV4cCI6MTc3OTgzNDUzMX0._3Nl4WwuZoe-BYzIMEbqfrfs-Xg1DxGB4O475i7i6QE";

    private static Role teacherRole = new Role("ROLE_DOCENTE");
    private static Role adminRole = new Role("ROLE_ADMIN");
    private static String validToken;
    private static String name = "john";
    private static String firstSurname = "doe";
    private static String secondSurname = "doe";
    private static String gender = "m";
    private static Set<Role> roles = new HashSet<>();
    private static String email = "johndoe@mail.com";
    private static String photoUrl = "photoUrl.com";
    private static User user = new User();

    @BeforeAll
    void SetUp() {
        jwtService = new JwtService();
        jwtService.setExpiration(3600000L);
        jwtService.setRefreshTokenExpiration(7200000L);
        jwtService.setSecret("long-secret-for-testing-asdfasdfasdf");

        roles.add(teacherRole);
        roles.add(adminRole);

        user.setEmail(email);
        user.setName(name);
        user.setFirstSurname(firstSurname);
        user.setSecondSurname(secondSurname);
        user.setGender(gender);
        user.setRoles(roles);
        validToken = jwtService.generateUserToken(user, photoUrl);
    }

    @Test
    @DisplayName("T-S12. Crear un token de usuario con nombre, roles y email.")
    void generateUserJwtTest() {
        String token = jwtService.generateUserToken(user, photoUrl);

        Set<String> actualRoles = jwtService
            .extractAuthorities(token)
            .stream()
            .map(role -> role.toString())
            .collect(Collectors.toSet());
        String actualEmail = jwtService.extractEmail(token);

        assertEquals(
            roles
                .stream()
                .map(role -> {
                    return role.getRole();
                })
                .collect(Collectors.toSet()),
            actualRoles
        );
        assertEquals(email, actualEmail);
    }

    @Test
    @DisplayName("T-S13. Validar un token de usuario valido.")
    void validatetoken() {
        Claims claims = jwtService.validateToken(validToken);

        assertThat(claims).isNotEmpty();
        assertEquals(email, claims.get("email"));
    }

    @Test
    @DisplayName("T-S14. Validar que un token expirado no funcione")
    void validateExpiredToken() {
        assertThatThrownBy(() ->
            jwtService.validateToken(expiredToken)
        ).isInstanceOf(JwtException.class);
    }
}
