package com.secureops.auth.auth;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.secureops.auth.security.SecurityEventService;
import com.secureops.auth.token.JwtProperties;
import com.secureops.auth.token.JwtService;
import com.secureops.auth.user.User;
import com.secureops.auth.user.UserRepository;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private SecurityEventService securityEventService;

    @Mock
    private JwtService jwtService;

    

    @Test
    void loginShouldReturnConfiguredTokenLifetime() {

        User user = new User(
                "test@example.com",
                "hashed-password"
        );

        when(userRepository.findByEmail("test@example.com"))
                .thenReturn(Optional.of(user));

        when(passwordEncoder.matches(
                "password",
                "hashed-password"
        )).thenReturn(true);

        when(jwtService.issueToken(user.getId(), user.getRole()))
                .thenReturn("sample-jwt-token");

        JwtProperties properties = new JwtProperties(1800);

        AuthService service = new AuthService(
                userRepository,
                passwordEncoder,
                securityEventService,
                jwtService,
                properties
        );

        LoginResponse response = service.login(
                new LoginRequest("test@example.com", "password"),
                "127.0.0.1",
                UUID.randomUUID()
        );

        assertEquals(1800, response.expiresIn());
        assertEquals("sample-jwt-token", response.accessToken());
        assertEquals("Bearer", response.tokenType());
    }
}