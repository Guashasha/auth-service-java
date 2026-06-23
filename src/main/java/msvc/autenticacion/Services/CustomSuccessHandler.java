package msvc.autenticacion.Services;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.NoSuchElementException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import msvc.autenticacion.Models.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class CustomSuccessHandler
    extends SimpleUrlAuthenticationSuccessHandler
{

    @Autowired
    private final JwtService jwtService;

    @Autowired
    private final RefreshTokenService refreshTokenService;

    @Autowired
    private final UserService userService;

    @Value("${frontend.url}")
    private String frontendUrl;

    @Value("${isDevelopment}")
    private Boolean isDevelopment;

    @Override
    public void onAuthenticationSuccess(
        HttpServletRequest request,
        HttpServletResponse response,
        Authentication authentication
    ) throws ServletException, IOException {
        try {
            Boolean secureCookies = true;

            if (isDevelopment) {
                secureCookies = false;
            }

            OAuth2AuthenticationToken token =
                (OAuth2AuthenticationToken) authentication;
            DefaultOAuth2User oAuth2User =
                (DefaultOAuth2User) token.getPrincipal();

            String email = oAuth2User.getAttribute("email");
            String name = oAuth2User.getAttribute("name");
            String photoUrl = oAuth2User.getAttribute("picture");

            User userData = null;

            try {
                userData = userService.getUserDetails(email).orElseThrow();
            } catch (IllegalArgumentException error) {
                response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
                return;
            } catch (NoSuchElementException error) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                return;
            }

            String accessToken = jwtService.generateUserToken(
                userData,
                name,
                photoUrl
            );
            String refreshToken = jwtService.generateRefreshToken(accessToken);
            refreshTokenService.saveRefreshToken(name, refreshToken);

            Cookie refreshTokenCookie = new Cookie(
                "refreshToken",
                refreshToken
            );
            refreshTokenCookie.setHttpOnly(true);
            refreshTokenCookie.setSecure(secureCookies);
            refreshTokenCookie.setPath("/");
            refreshTokenCookie.setDomain("");

            Cookie accessTokenCookie = new Cookie("accessToken", accessToken);
            accessTokenCookie.setHttpOnly(false);
            accessTokenCookie.setSecure(secureCookies);
            accessTokenCookie.setPath("/");
            accessTokenCookie.setDomain("");

            response.addCookie(refreshTokenCookie);
            response.addCookie(accessTokenCookie);

            response.sendRedirect(frontendUrl);
        } catch (Exception e) {
            log.error("Error during OAuth2 success handler: ", e);
            String errorMsg;

            if (isDevelopment) {
                errorMsg = URLEncoder.encode(
                    "Failed to create user: " + e.getMessage(),
                    StandardCharsets.UTF_8
                );
            } else {
                errorMsg = "Ocurrió un error al iniciar sesión";
            }

            response.sendRedirect(frontendUrl + "?error=" + errorMsg);
        }
    }
}
