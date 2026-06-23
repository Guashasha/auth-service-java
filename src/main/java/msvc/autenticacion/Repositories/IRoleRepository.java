package msvc.autenticacion.Repositories;

import msvc.autenticacion.Models.Role;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IRoleRepository extends JpaRepository<Role, Long> {}
