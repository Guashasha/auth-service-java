package msvc.autenticacion.DTO;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class M2MClientCreationRequest {

    @NotBlank(message = "serviceId es requerido")
    @Pattern(
        regexp = "^[a-z0-9-]+$",
        message = "serviceId solo puede contener minúsculas, números y guiones"
    )
    @Size(
        min = 3,
        max = 50,
        message = "serviceId debe tener entre 3 y 50 caracteres"
    )
    private String serviceId;

    @NotEmpty(message = "scopes no puede estar vacío")
    private List<String> scopes;
}
