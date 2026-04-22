package fpt.tuanhm43.authentication.dtos.auth.request;

import lombok.Data;

@Data
public class ChangePasswordRequest {
    private String oldPassword;
    private String newPassword;
}
