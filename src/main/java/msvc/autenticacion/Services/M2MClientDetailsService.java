package msvc.autenticacion.Services;

import java.util.ArrayList;
import java.util.List;
import javax.naming.directory.InvalidAttributesException;
import msvc.autenticacion.Models.M2MClient;
import msvc.autenticacion.Repositories.IM2MClientRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class M2MClientDetailsService implements UserDetailsService {

    @Autowired
    private IM2MClientRepository clientRepository;

    @Override
    public UserDetails loadUserByUsername(String serviceId)
        throws UsernameNotFoundException {
        if (serviceId == null || serviceId.isBlank()) {
            throw new IllegalArgumentException(
                "La id de servicio no puede estar vacía"
            );
        }

        M2MClient client = clientRepository
            .findByServiceId(serviceId)
            .orElseThrow(() ->
                new UsernameNotFoundException(
                    "Cliente no encontrado: " + serviceId
                )
            );

        if (!client.isEnabled()) {
            throw new UsernameNotFoundException("Cliente deshabilitado");
        }

        List<GrantedAuthority> authorities = new ArrayList<>();

        for (String scope : client.getScopes()) {
            if (scope.startsWith("ROLE_")) {
                authorities.add(new SimpleGrantedAuthority(scope));
            } else {
                authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
            }
        }

        return User.builder()
            .username(client.getServiceId())
            .password(client.getServiceSecret())
            .authorities(authorities)
            .build();
    }

    public M2MClient createUser(M2MClient serviceDetails)
        throws InvalidAttributesException, DuplicateKeyException {
        if (serviceDetails == null || serviceDetails.isValid() == false) {
            throw new InvalidAttributesException(
                "La información del nuevo servicio no es correcta, verifique los datos."
            );
        }

        if (
            clientRepository
                .findByServiceId(serviceDetails.getServiceId())
                .isPresent()
        ) {
            throw new DuplicateKeyException("Ya existe un usuario con ese id.");
        }

        serviceDetails = clientRepository.save(serviceDetails);
        return serviceDetails;
    }
}
