package fpt.tuanhm43.authentication.services.impl;

import fpt.tuanhm43.authentication.configs.JwtTokenProvider;
import fpt.tuanhm43.authentication.dtos.auth.request.LoginRequest;
import fpt.tuanhm43.authentication.dtos.auth.request.RegisterRequest;
import fpt.tuanhm43.authentication.dtos.auth.response.AuthResponse;
import fpt.tuanhm43.authentication.entities.User;
import fpt.tuanhm43.authentication.exceptions.CustomException;
import fpt.tuanhm43.authentication.mappers.UserMapper;
import fpt.tuanhm43.authentication.repositories.UserRepository;
import fpt.tuanhm43.authentication.services.AuthService;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@AllArgsConstructor
public class AuthServiceImpl implements AuthService {

    private AuthenticationManager authenticationManager;
    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private JwtTokenProvider jwtTokenProvider;
    private UserMapper userMapper;

    @Override
    public AuthResponse login(LoginRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);

        String token = jwtTokenProvider.generateToken(authentication);

        AuthResponse authResponse = new AuthResponse();
        authResponse.setAccessToken(token);
        authResponse.setTokenType("Bearer");

        return authResponse;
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
}