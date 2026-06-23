package msvc.autenticacion.Models;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Setter
@Getter
@Entity
@Table(
    name = "refresh_tokens",
    indexes = { @Index(name = "idx_token_hash", columnList = "tokenHash") }
)
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private Long id;

    @Column(nullable = false)
    private String username;

    @Column(nullable = false, unique = true)
    private String tokenHash;

    private boolean revoked = false;

    private LocalDateTime revokedAt;

    private LocalDateTime createdAt;

    private LocalDateTime expiryDate;

    @Column(length = 15)
    private String revokedReason = "";
}
