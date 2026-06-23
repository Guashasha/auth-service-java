package msvc.autenticacion.Services;

import java.util.Optional;
import msvc.autenticacion.Models.User;
import msvc.autenticacion.Repositories.IUserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    @Autowired
    private IUserRepository userRepository;

    public Optional<User> getUserDetails(String email) {
        if (email == null || email.isBlank() || email.isEmpty()) {
            throw new IllegalArgumentException("El correo es obligatorio");
        }

        return userRepository.findByEmail(email);
    }
}
