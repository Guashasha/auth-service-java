package msvc.autenticacion.Security;

import msvc.autenticacion.Services.M2MClientDetailsService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class M2MAuthProvider implements AuthenticationProvider {

    @Autowired
    private M2MClientDetailsService m2mClientDetailsService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Override
    public Authentication authenticate(Authentication authentication)
        throws AuthenticationException {
        String serviceName = authentication.getName();
        String serviceSecret = authentication.getCredentials().toString();

        try {
            UserDetails clientDetails =
                m2mClientDetailsService.loadUserByUsername(serviceName);

            boolean matches = passwordEncoder.matches(
                serviceSecret,
                clientDetails.getPassword()
            );

            if (!matches) {
                throw new BadCredentialsException("Credenciales inválidas");
            }

            return new UsernamePasswordAuthenticationToken(
                clientDetails.getUsername(),
                null,
                clientDetails.getAuthorities()
            );
        } catch (UsernameNotFoundException e) {
            throw new BadCredentialsException("Credenciales inválidas");
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(
            authentication
        );
    }
}
