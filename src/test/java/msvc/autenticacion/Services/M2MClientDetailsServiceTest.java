package msvc.autenticacion.Services;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;
import javax.naming.directory.InvalidAttributesException;
import msvc.autenticacion.Models.M2MClient;
import msvc.autenticacion.Repositories.IM2MClientRepository;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.context.ActiveProfiles;

@ExtendWith(MockitoExtension.class)
@ActiveProfiles("test")
public class M2MClientDetailsServiceTest {

    @Mock
    IM2MClientRepository repository;

    @InjectMocks
    private M2MClientDetailsService clientService;

    @Captor
    private ArgumentCaptor<M2MClient> clientCaptor;

    private static M2MClient disabledClient;
    private static M2MClient validClient;

    @BeforeAll
    static void setUp() {
        disabledClient = new M2MClient();
        disabledClient.setEnabled(false);
        disabledClient.setServiceId("servicio-desactivado");
        disabledClient.setId(1L);
        disabledClient.setServiceSecret("holamundo");

        validClient = new M2MClient();
        validClient.setId(2L);
        validClient.setServiceId("servicio-valido");
        validClient.setServiceSecret("adiosmundo");
    }

    @Nested
    @DisplayName("Pruebas del método loadUserByUsernanme")
    class LoadByUsernameTests {

        @Test
        @DisplayName("T-S1. Buscar un cliente usando un id no existente.")
        void findNonExistingClient() {
            String serviceId = "non-existent";
            String expectedMessage = "Cliente no encontrado: " + serviceId;

            when(repository.findByServiceId(serviceId)).thenReturn(
                Optional.empty()
            );

            assertThatThrownBy(() ->
                clientService.loadUserByUsername(serviceId)
            )
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByServiceId(serviceId);
        }

        @Test
        @DisplayName("T-S2. Buscar un cliente que está desactivado.")
        void findDisabledClient() {
            String serviceId = disabledClient.getServiceId();
            String expectedMessage = "Cliente deshabilitado";

            when(repository.findByServiceId(serviceId)).thenReturn(
                Optional.of(disabledClient)
            );

            assertThatThrownBy(() ->
                clientService.loadUserByUsername(serviceId)
            )
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByServiceId(serviceId);
        }

        @Test
        @DisplayName("T-S3. Buscar un cliente usando null como id.")
        void findUsingNullId() {
            String serviceId = null;
            String expectedMessage = "La id de servicio no puede estar vacía";

            assertThatThrownBy(() ->
                clientService.loadUserByUsername(serviceId)
            )
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName("T-S4. Buscar un cliente usando una cadena vacía como id.")
        void findUsingEmptyId() {
            String serviceId = "";
            String expectedMessage = "La id de servicio no puede estar vacía";

            assertThatThrownBy(() ->
                clientService.loadUserByUsername(serviceId)
            )
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName("T-S5. Buscar un cliente válido con un id válido.")
        void findValidClient() {
            String serviceId = validClient.getServiceId();

            when(repository.findByServiceId(serviceId)).thenReturn(
                Optional.of(validClient)
            );

            UserDetails client = clientService.loadUserByUsername(serviceId);

            assertThat(client).isNotNull();
            assertEquals(serviceId, client.getUsername());
            assertEquals(validClient.getServiceSecret(), client.getPassword());

            verify(repository).findByServiceId(serviceId);
        }
    }

    @Nested
    @DisplayName("Pruebas del método createUser")
    class createUserTests {

        @Test
        @DisplayName("T-S6. Crear un cliente m2m valido.")
        void createUser() {
            M2MClient result = null;

            when(repository.save(validClient)).thenReturn(validClient);
            when(
                repository.findByServiceId(validClient.getServiceId())
            ).thenReturn(Optional.empty());

            try {
                result = clientService.createUser(validClient);
            } catch (InvalidAttributesException e) {
                e.printStackTrace();
            }

            verify(repository).findByServiceId(validClient.getServiceId());
            verify(repository).save(clientCaptor.capture());
            M2MClient clientUsed = clientCaptor.getValue();

            assertEquals(clientUsed.getServiceId(), result.getServiceId());

            assertThat(result).isNotNull();
            assertEquals(validClient.getServiceId(), result.getServiceId());
        }

        @Test
        @DisplayName("T-S7. Intentar crear un cliente m2m con un nombre vacío.")
        void createUserWithEmptyName() {
            String expectedMessage =
                "La información del nuevo servicio no es correcta";

            M2MClient wrongClient = new M2MClient();
            wrongClient.setServiceId("");
            wrongClient.setServiceSecret("contrasena");

            assertThatThrownBy(() -> clientService.createUser(wrongClient))
                .isInstanceOf(InvalidAttributesException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName("T-S8. Intentar crear un cliente m2m con un nombre null.")
        void createUserWithNullName() {
            String expectedMessage =
                "La información del nuevo servicio no es correcta";

            M2MClient wrongClient = new M2MClient();
            wrongClient.setServiceId(null);
            wrongClient.setServiceSecret("contrasena");

            assertThatThrownBy(() -> clientService.createUser(wrongClient))
                .isInstanceOf(InvalidAttributesException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName(
            "T-S9. Intentar crear un cliente m2m con una contraseña vacía."
        )
        void createUserWithEmptyPassword() {
            String expectedMessage =
                "La información del nuevo servicio no es correcta";

            M2MClient wrongClient = new M2MClient();
            wrongClient.setServiceId("servicio");
            wrongClient.setServiceSecret("");

            assertThatThrownBy(() -> clientService.createUser(wrongClient))
                .isInstanceOf(InvalidAttributesException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName(
            "T-S10. Intentar crear un cliente m2m con una contraseña null."
        )
        void createUserWithNullPassword() {
            String expectedMessage =
                "La información del nuevo servicio no es correcta";

            M2MClient wrongClient = new M2MClient();
            wrongClient.setServiceId("servicio");
            wrongClient.setServiceSecret(null);

            assertThatThrownBy(() -> clientService.createUser(wrongClient))
                .isInstanceOf(InvalidAttributesException.class)
                .hasMessageContaining(expectedMessage);
        }

        @Test
        @DisplayName(
            "T-S11. Intentar crear un cliente m2m con un id que ya existe"
        )
        void createUserWithExistingId() {
            String expectedMessage = "Ya existe un usuario con ese id";
            String serviceId = "duplicado";

            M2MClient duplicateClient = new M2MClient();
            duplicateClient.setServiceId(serviceId);
            duplicateClient.setServiceSecret("serviceSecret");

            when(repository.findByServiceId(serviceId)).thenReturn(
                Optional.of(duplicateClient)
            );

            assertThatThrownBy(() -> clientService.createUser(duplicateClient))
                .isInstanceOf(DuplicateKeyException.class)
                .hasMessageContaining(expectedMessage);

            verify(repository).findByServiceId(serviceId);
        }
    }
}
