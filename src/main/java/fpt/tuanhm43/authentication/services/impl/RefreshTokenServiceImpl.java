package fpt.tuanhm43.authentication.services.impl;

import fpt.tuanhm43.authentication.entities.RefreshToken;
import fpt.tuanhm43.authentication.entities.User;
import fpt.tuanhm43.authentication.exceptions.CustomException;
import fpt.tuanhm43.authentication.repositories.RefreshTokenRepository;
import fpt.tuanhm43.authentication.repositories.UserRepository;
import fpt.tuanhm43.authentication.services.RefreshTokenService;
import jakarta.transaction.Transactional;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class RefreshTokenServiceImpl implements RefreshTokenService {

    @Value("${app.jwt.refresh-expiration:604800000}")
    private Long refreshTokenDurationMs;

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;

    @Override
    @Transactional
    public RefreshToken createRefreshToken(Long userId) {
        // Xóa token cũ nếu có trước khi tạo mới (Logout các phiên cũ)
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new CustomException("User không tồn tại!"));
        refreshTokenRepository.deleteByUser(user);
        refreshTokenRepository.flush();
        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .token(UUID.randomUUID().toString())
                .expiryDate(Instant.now().plusMillis(refreshTokenDurationMs))
                .build();

        return refreshTokenRepository.save(refreshToken);
    }

    @Override
    public RefreshToken verifyExpiration(RefreshToken token) {
        if (token.getExpiryDate().compareTo(Instant.now()) < 0) {
            refreshTokenRepository.delete(token);
            throw new CustomException("Refresh token đã hết hạn. Vui lòng đăng nhập lại.");
        }
        return token;
    }

    @Override
    public Optional<RefreshToken> findByToken(String token) {
        return refreshTokenRepository.findByToken(token);
    }

    @Transactional
    @Override
    public void deleteByUserId(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new CustomException("User không tồn tại!"));
        refreshTokenRepository.deleteByUser(user);
    }
}