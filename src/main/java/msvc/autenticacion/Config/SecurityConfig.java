package msvc.autenticacion.Config;

import java.util.List;
import msvc.autenticacion.Security.JWTAuthFilter;
import msvc.autenticacion.Security.M2MAuthProvider;
import msvc.autenticacion.Services.CustomSuccessHandler;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private M2MAuthProvider m2mAuthProvider;

    private JWTAuthFilter JWTFilter;

    private CustomSuccessHandler customSuccessHandler;

    public SecurityConfig(
        M2MAuthProvider m2mAuthProvider,
        JWTAuthFilter JWTFilter,
        CustomSuccessHandler successHandler
    ) {
        this.m2mAuthProvider = m2mAuthProvider;
        this.JWTFilter = JWTFilter;
        this.customSuccessHandler = successHandler;
    }

    @Bean
    @Order(1)
    public SecurityFilterChain oauthFilterChain(HttpSecurity http)
        throws Exception {
        http.securityMatcher("/oauth2/**", "/login/**")
            .csrf(csrf -> csrf.disable())
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .oauth2Login(oauth2 -> oauth2.successHandler(customSuccessHandler));

        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain m2mFilterChain(HttpSecurity http) {
        http.securityMatcher("/auth/service/**")
            .csrf(csrf -> csrf.disable())
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            )
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .authenticationProvider(m2mAuthProvider)
            .addFilterBefore(
                JWTFilter,
                UsernamePasswordAuthenticationFilter.class
            );

        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain apiFilterChain(HttpSecurity http)
        throws Exception {
        http.csrf(csrf -> csrf.disable())
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            )
            .authorizeHttpRequests(auth ->
                auth
                    // Endpoints públicos
                    .requestMatchers(
                        "/auth/refresh",
                        "/v3/api-docs/**",
                        "/swagger-ui/**"
                    )
                    .permitAll()
                    // Endpoints protegidos
                    .requestMatchers("/auth/admin/**")
                    .hasRole("ADMIN")
                    // Demás endpoints
                    .anyRequest()
                    .authenticated()
            )
            .addFilterBefore(
                JWTFilter,
                UsernamePasswordAuthenticationFilter.class
            );

        return http.build();
    }

    @Bean
    public AuthenticationManager authenticationManager(
        AuthenticationConfiguration config
    ) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(List.of("http://localhost:5500"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source =
            new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
