package msvc.autenticacion.Models;

import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.Getter;
import lombok.Setter;

@Setter
@Getter
@Entity
@Table(name = "m2m_clients")
public class M2MClient {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private Long id;

    @Column(name = "service_id", unique = true, nullable = false, length = 100)
    private String serviceId;

    @Column(name = "service_secret", nullable = false)
    private String serviceSecret;

    @Column(nullable = false)
    private boolean enabled = true;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(
        name = "client_scopes",
        joinColumns = @JoinColumn(name = "client_id")
    )
    @Column(name = "scope")
    private List<String> scopes = new ArrayList<>();

    public boolean isValid() {
        if (this.serviceId == null || this.serviceSecret == null) {
            return false;
        }

        Pattern serviceIdPattern = Pattern.compile(
            "^[a-z0-9-]+$",
            Pattern.CASE_INSENSITIVE
        );
        Matcher matcher = serviceIdPattern.matcher(this.serviceId);

        return (
            !this.serviceId.isBlank() &&
            matcher.matches() &&
            !this.serviceSecret.isBlank()
        );
    }

    public boolean areScopesValid() {
        return this.scopes
            .stream()
            .allMatch(
                scope -> !scope.isBlank() && !scope.isEmpty() && scope != null
            );
    }
}
