package msvc.autenticacion.Security;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
import msvc.autenticacion.Services.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Slf4j
public class JWTAuthFilter extends OncePerRequestFilter {

    @Autowired
    private JwtService jwtService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return (
            path.equals("/auth/servicio/token") ||
            path.equals("/auth/credenciales/login") ||
            path.startsWith("/login/") ||
            path.startsWith("/oauth2/")
        );
    }

    @Override
    protected void doFilterInternal(
        HttpServletRequest request,
        HttpServletResponse response,
        FilterChain filterChain
    ) throws ServletException, IOException {
        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);

            try {
                String subject = jwtService.extractSubject(token);
                var authorities = jwtService.extractAuthorities(token);

                UserDetails userDetails = User.builder()
                    .username(subject)
                    .password("")
                    .authorities(authorities)
                    .build();

                log.info("Authorities: " + authorities);
                UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        authorities
                    );

                SecurityContextHolder.getContext().setAuthentication(
                    authentication
                );
            } catch (JwtException error) {
                logger.error(
                    "Error validando JWT, JWTException: " + error.getMessage()
                );
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response
                    .getWriter()
                    .write("{\"error\": \"Token inválido o expirado\"}");
                return;
            } catch (Exception error) {
                logger.error("Error validando JWT: " + error.getMessage());
                return;
            }
        }

        filterChain.doFilter(request, response);
    }
}
