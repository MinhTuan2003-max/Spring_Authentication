package fpt.tuanhm43.authentication.services;

import fpt.tuanhm43.authentication.dtos.auth.request.ChangePasswordRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.LoginRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.RegisterRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.TokenRefreshRequest;
import fpt.tuanhm43.authentication.dtos.auth.response.AuthResponse;

public interface AuthService {
    AuthResponse login(LoginRequest request);
    String register(RegisterRequest request);
    AuthResponse refreshToken(TokenRefreshRequest request);
    void logout();
    String changePassword(ChangePasswordRequest request);
}