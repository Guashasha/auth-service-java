package msvc.autenticacion.Repositories;

import java.util.Optional;
import msvc.autenticacion.Models.User;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IUserRepository extends JpaRepository<User, Long> {
    Optional<User> findByEmail(String email);
}
