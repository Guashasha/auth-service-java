package msvc.autenticacion.DTO;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class M2MLoginRequest {

    @NotBlank(message = "serviceName no puede dejarse vacío")
    @NotNull(message = "serviceName no puede dejarse vacío")
    private String serviceName;

    @NotBlank(message = "servicePassword no puede dejarse vacía")
    @NotNull(message = "servicePassword no puede dejarse vacía")
    private String servicePassword;
}
