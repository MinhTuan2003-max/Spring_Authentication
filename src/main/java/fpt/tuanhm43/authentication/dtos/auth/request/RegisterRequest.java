package fpt.tuanhm43.authentication.dtos.auth.request;

import lombok.Data;

@Data
public class RegisterRequest {
    private String username;
    private String password;
    private String email;
}