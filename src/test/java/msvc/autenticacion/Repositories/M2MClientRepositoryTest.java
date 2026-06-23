package msvc.autenticacion.Repositories;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import msvc.autenticacion.Models.M2MClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.test.context.ActiveProfiles;

@DataJpaTest
@ActiveProfiles("test")
public class M2MClientRepositoryTest {

    @Autowired
    IM2MClientRepository m2mClientRepository;

    @BeforeEach
    void setUp() {
        m2mClientRepository.deleteAll();

        M2MClient service1 = new M2MClient();
        service1.setServiceId("test-service-1");
        service1.setServiceSecret("secretPassword123");

        List<String> scopes = new ArrayList<>();
        scopes.add("bitacora:write");
        scopes.add("bitacora:read");
        service1.setScopes(scopes);

        m2mClientRepository.save(service1);
    }

    @Nested
    @DisplayName("Pruebas del método save del repositorio")
    public class CreateClientTests {

        @Test
        @DisplayName("T-R1. Crear cuenta para servicio cliente.")
        void createClient() {
            String serviceId = "test-service-2";
            String serviceSecret = "verysecret";
            M2MClient service = new M2MClient();
            service.setServiceId(serviceId);
            service.setServiceSecret(serviceSecret);

            List<String> scopes = new ArrayList<>();
            scopes.add("bitacora:read");
            service.setScopes(scopes);

            M2MClient result = m2mClientRepository.save(service);

            assertNotNull(result);
            assertEquals(serviceId, result.getServiceId());
            assertEquals(serviceSecret, result.getServiceSecret());
        }

        @Test
        @DisplayName("T-R2. Crear cuenta para servicio con contraseña null.")
        void createClientNullPassword() {
            String serviceId = "test-service-2";
            String serviceSecret = null;
            M2MClient service = new M2MClient();
            service.setServiceId(serviceId);
            service.setServiceSecret(serviceSecret);

            List<String> scopes = new ArrayList<>();
            scopes.add("bitacora:read");
            service.setScopes(scopes);

            M2MClient result = m2mClientRepository.save(service);

            assertNotNull(result);
            assertEquals(serviceId, result.getServiceId());
            assertEquals(serviceSecret, result.getServiceSecret());
        }

        @Test
        @DisplayName("T-R3. Crear cuenta para servicio con id null.")
        void createClientNullId() {
            String serviceId = null;
            String serviceSecret = "verysecret";
            M2MClient service = new M2MClient();
            service.setServiceId(serviceId);
            service.setServiceSecret(serviceSecret);

            List<String> scopes = new ArrayList<>();
            scopes.add("bitacora:read");
            service.setScopes(scopes);

            M2MClient result = m2mClientRepository.save(service);

            assertNotNull(result);
            assertEquals(serviceId, result.getServiceId());
            assertEquals(serviceSecret, result.getServiceSecret());
        }
    }

    @Nested
    @DisplayName("Pruebas del método findByServiceId del repositorio")
    public class FindByServiceTests {

        @Test
        @DisplayName(
            "T-R4. Obtener información de cuenta de servicio por id de servicio."
        )
        void findClientByServiceId() {
            String serviceId = "test-service-1";

            Optional<M2MClient> result = m2mClientRepository.findByServiceId(
                serviceId
            );

            assertTrue(result.isPresent());
            assertEquals(serviceId, result.get().getServiceId());
            assertNotNull(result.get().getServiceSecret());
        }

        @Test
        @DisplayName(
            "T-R5. Obtener información de cuenta de un servicio inexistente por id de servicio."
        )
        void findNonExistingClientByServiceId() {
            String serviceId = "test-service-256";

            Optional<M2MClient> result = m2mClientRepository.findByServiceId(
                serviceId
            );

            assertTrue(result.isEmpty());
        }

        @Test
        @DisplayName("T-R6. Intentar obtener información con un id vacío")
        void findWithEmptyId() {
            String serviceId = "";

            Optional<M2MClient> result = m2mClientRepository.findByServiceId(
                serviceId
            );

            assertTrue(result.isEmpty());
        }

        @Test
        @DisplayName("T-R7. Intentar obtener información con un id null")
        void findWithNullId() {
            String serviceId = null;

            Optional<M2MClient> result = m2mClientRepository.findByServiceId(
                serviceId
            );

            assertTrue(result.isEmpty());
        }
    }
}
