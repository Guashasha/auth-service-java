package msvc.autenticacion.Repositories;

import java.util.Optional;
import msvc.autenticacion.Models.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IRefreshTokenRepository
    extends JpaRepository<RefreshToken, Long>
{
    Optional<RefreshToken> findByTokenHash(String tokenHash);
}
