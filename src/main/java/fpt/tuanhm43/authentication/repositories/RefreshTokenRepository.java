package fpt.tuanhm43.authentication.repositories;

import fpt.tuanhm43.authentication.entities.RefreshToken;
import fpt.tuanhm43.authentication.entities.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {
    Optional<RefreshToken> findByToken(String token);
    void deleteByUser(User user);
}
