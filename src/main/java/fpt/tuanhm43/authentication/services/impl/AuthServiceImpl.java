package fpt.tuanhm43.authentication.services.impl;

import fpt.tuanhm43.authentication.configs.JwtTokenProvider;
import fpt.tuanhm43.authentication.dtos.auth.request.LoginRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.RegisterRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.TokenRefreshRequest;
import fpt.tuanhm43.authentication.dtos.auth.response.AuthResponse;
import fpt.tuanhm43.authentication.entities.RefreshToken;
import fpt.tuanhm43.authentication.entities.User;
import fpt.tuanhm43.authentication.exceptions.CustomException;
import fpt.tuanhm43.authentication.mappers.UserMapper;
import fpt.tuanhm43.authentication.repositories.UserRepository;
import fpt.tuanhm43.authentication.services.AuthService;
import lombok.AllArgsConstructor;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@AllArgsConstructor
public class AuthServiceImpl implements AuthService {

    private AuthenticationManager authenticationManager;
    private UserRepository userRepository;
    private RefreshTokenServiceImpl refreshTokenService;
    private PasswordEncoder passwordEncoder;
    private JwtTokenProvider jwtTokenProvider;
    private UserMapper userMapper;

    @Override
    public AuthResponse login(LoginRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);
        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new CustomException("Không tìm thấy người dùng!"));

        String accessToken = jwtTokenProvider.generateToken(authentication);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user.getId());

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken.getToken())
                .build();
    }


    @Override
    public String register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new CustomException("Username đã tồn tại!");
        }

        User user = userMapper.toUser(request);
        user.setPassword(passwordEncoder.encode(request.getPassword()));

        userRepository.save(user);

        return "Đăng ký thành công!";
    }

    @Override
    public AuthResponse refreshToken(TokenRefreshRequest request) {
        return refreshTokenService.findByToken(request.getRefreshToken())
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUser)
                .map(user -> {
                    String token = jwtTokenProvider.generateTokenFromUsername(user.getUsername());
                    return AuthResponse.builder()
                            .accessToken(token)
                            .refreshToken(request.getRefreshToken())
                            .build();
                })
                .orElseThrow(() -> new CustomException("Refresh token không tồn tại trong DB!"));
    }

    @Override
    public void logout() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        if (auth == null || !auth.isAuthenticated() || auth.getName().equals("anonymousUser")) {
            throw new CustomException("Bạn chưa đăng nhập hoặc token không hợp lệ!");
        }

        User user = userRepository.findByUsername(auth.getName())
                .orElseThrow(() -> new CustomException("Người dùng không tồn tại!"));

        refreshTokenService.deleteByUserId(user.getId());
        SecurityContextHolder.clearContext();
    }
}