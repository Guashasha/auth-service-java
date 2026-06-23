package msvc.autenticacion.Repositories;

import java.util.Optional;
import msvc.autenticacion.Models.M2MClient;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IM2MClientRepository extends JpaRepository<M2MClient, Long> {
    Optional<M2MClient> findByServiceId(String serviceId);
}
