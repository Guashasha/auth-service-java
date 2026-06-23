package msvc.autenticacion.Controllers;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.stream.Collectors;
import javax.naming.directory.InvalidAttributesException;
import lombok.extern.slf4j.Slf4j;
import msvc.autenticacion.DTO.M2MClientCreationRequest;
import msvc.autenticacion.DTO.M2MLoginRequest;
import msvc.autenticacion.DTO.NewClientResponse;
import msvc.autenticacion.Helpers.SecretGenerator;
import msvc.autenticacion.Models.M2MClient;
import msvc.autenticacion.Models.User;
import msvc.autenticacion.Services.JwtService;
import msvc.autenticacion.Services.M2MClientDetailsService;
import msvc.autenticacion.Services.RefreshTokenService;
import msvc.autenticacion.Services.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@Slf4j
public class AuthController {

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private M2MClientDetailsService m2mClientDetailsService;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private UserService userService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Value("${isDevelopment}")
    private Boolean isDevelopment;

    @PostMapping("/refresh")
    public ResponseEntity<Object> refreshAccessToken(
        HttpServletRequest request,
        HttpServletResponse response
    ) {
        String refreshToken = null;
        Cookie[] cookies = request.getCookies();

        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals("refreshToken")) {
                    refreshToken = cookie.getValue();
                    break;
                }
            }
        }

        if (refreshToken == null) {
            return ResponseEntity.status(401).body(
                Map.of("error", "No se encontró el refresh token")
            );
        }

        try {
            refreshTokenService.validateAndRevoke(refreshToken);
        } catch (JwtException | BadCredentialsException error) {
            log.error(error.getMessage());
            return ResponseEntity.status(401).body(
                Map.of("error", "Token inválido o expirado")
            );
        }

        Claims validatedToken;
        try {
            validatedToken = jwtService.validateToken(refreshToken);
        } catch (JwtException error) {
            log.error(error.getMessage());
            return ResponseEntity.status(401).body(
                Map.of("error", "Token inválido o expirado")
            );
        }

        if (validatedToken == null || validatedToken.isEmpty()) {
            return ResponseEntity.status(401).body(
                Map.of("error", "Credenciales invalidas")
            );
        }

        String username = jwtService.extractSubject(refreshToken);
        String email = jwtService.extractEmail(refreshToken);
        String photoUrl = jwtService.extractPhotoUrl(refreshToken);

        User userData = null;

        try {
            userService.getUserDetails(email).orElseThrow();
        } catch (NoSuchElementException error) {
            return ResponseEntity.notFound().build();
        }

        String newAccessToken = jwtService.generateUserToken(
            userData,
            username,
            photoUrl
        );
        String newRefreshToken = jwtService.generateRefreshToken(
            newAccessToken
        );
        refreshTokenService.saveRefreshToken(username, newRefreshToken);

        Cookie refreshTokenCookie = new Cookie("refreshToken", newRefreshToken);
        refreshTokenCookie.setHttpOnly(true);
        refreshTokenCookie.setSecure(!isDevelopment);
        refreshTokenCookie.setPath("/");
        response.addCookie(refreshTokenCookie);

        return ResponseEntity.ok(Map.of("accessToken", newAccessToken));
    }

    @PostMapping("/service/token")
    public ResponseEntity<Object> m2mLogin(
        @RequestBody M2MLoginRequest request
    ) {
        Authentication auth;
        try {
            auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                    request.getServiceName(),
                    request.getServicePassword()
                )
            );
        } catch (BadCredentialsException error) {
            return ResponseEntity.status(401).body(
                Map.of("error", "Credenciales invalidas")
            );
        }

        UserDetails clientDetails = m2mClientDetailsService.loadUserByUsername(
            auth.getName()
        );

        List<String> scopes = clientDetails
            .getAuthorities()
            .stream()
            .map(authority -> authority.getAuthority().replace("SCOPE_", ""))
            .collect(Collectors.toList());

        String token = jwtService.generateM2MToken(auth.getName(), scopes);

        Map<String, Object> response = new HashMap<>();
        response.put("access_token", token);
        response.put("token_type", "Bearer");
        response.put("expires_in", 3600);
        response.put("scope", String.join(" ", scopes));
        return ResponseEntity.ok(response);
    }

    @PostMapping("/admin/serviceAccount")
    public ResponseEntity<Object> createM2MAccount(
        @RequestBody M2MClientCreationRequest request
    ) {
        M2MClient newClient = new M2MClient();
        newClient.setServiceId(request.getServiceId());
        newClient.setScopes(request.getScopes());

        if (request.getScopes().isEmpty() || !newClient.areScopesValid()) {
            return ResponseEntity.badRequest().body(
                Map.of("error", "Los scopes (permisos) son obligatorios.")
            );
        }

        String rawSecret = SecretGenerator.generateSecureRandomSecret();
        String hashedSecret = passwordEncoder.encode(rawSecret);

        newClient.setServiceSecret(hashedSecret);

        M2MClient clientCreated;
        try {
            clientCreated = m2mClientDetailsService.createUser(newClient);
        } catch (InvalidAttributesException error) {
            return ResponseEntity.badRequest().body(
                Map.of("error", error.getMessage())
            );
        } catch (DuplicateKeyException error) {
            return ResponseEntity.status(409).body(
                Map.of("error", error.getMessage())
            );
        }

        NewClientResponse newClientDto = new NewClientResponse();
        newClientDto.setServiceId(clientCreated.getServiceId());
        newClientDto.setServiceSecret(rawSecret);
        newClientDto.setScopes(clientCreated.getScopes());

        return ResponseEntity.status(201).body(newClientDto);
    }
}
