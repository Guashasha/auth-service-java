package msvc.autenticacion.DTO;

import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class NewClientResponse {

    private String serviceId;
    private String serviceSecret;
    private List<String> scopes;
}
