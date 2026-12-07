
package com.secureops.auth.auth;

import java.time.OffsetDateTime;
import java.util.Locale;
import java.util.UUID;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.secureops.auth.security.SecurityEventService;
import com.secureops.auth.token.JwtProperties;
import com.secureops.auth.token.JwtService;
import com.secureops.auth.user.User;
import com.secureops.auth.user.UserRepository;

@Service
public class AuthService {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCK_MINUTES = 15;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecurityEventService securityEventService;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            SecurityEventService securityEventService,
            JwtService jwtService,
            JwtProperties jwtProperties
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.securityEventService = securityEventService;
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
    }

    @Transactional
    public RegisterResponse register(RegisterRequest request) {

        String normalizedEmail =
                request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(normalizedEmail)) {
            throw new IllegalArgumentException(
                    "Email is already registered"
            );
        }

        String passwordHash =
                passwordEncoder.encode(request.password());

        User user = new User(
                normalizedEmail,
                passwordHash
        );

        User savedUser = userRepository.save(user);

        return new RegisterResponse(
                savedUser.getId(),
                savedUser.getEmail(),
                savedUser.getRole()
        );
    }

    @Transactional(
            noRollbackFor = AuthenticationFailedException.class
    )
    public LoginResponse login(
            LoginRequest request,
            String sourceIp,
            UUID requestId
    ) {

        String normalizedEmail =
                request.email().trim().toLowerCase(Locale.ROOT);

        User user = userRepository.findByEmail(normalizedEmail)
                .orElse(null);

        if (user == null) {

            securityEventService.record(
                    "LOGIN_FAILURE",
                    null,
                    normalizedEmail,
                    sourceIp,
                    requestId,
                    "FAILURE",
                    "INVALID_CREDENTIALS"
            );

            throw new AuthenticationFailedException(
                    "Invalid email or password"
            );
        }

        if (!user.isEnabled()) {

            securityEventService.record(
                    "LOGIN_FAILURE",
                    user.getId(),
                    user.getEmail(),
                    sourceIp,
                    requestId,
                    "FAILURE",
                    "ACCOUNT_DISABLED"
            );

            throw new AuthenticationFailedException(
                    "Account is disabled"
            );
        }

        if (user.isLocked()) {

            securityEventService.record(
                    "LOGIN_FAILURE",
                    user.getId(),
                    user.getEmail(),
                    sourceIp,
                    requestId,
                    "FAILURE",
                    "ACCOUNT_LOCKED"
            );

            throw new AuthenticationFailedException(
                    "Account is temporarily locked"
            );
        }

        if (!passwordEncoder.matches(
                request.password(),
                user.getPasswordHash()
        )) {

            user.recordFailedLogin();

            securityEventService.record(
                    "LOGIN_FAILURE",
                    user.getId(),
                    user.getEmail(),
                    sourceIp,
                    requestId,
                    "FAILURE",
                    "INVALID_CREDENTIALS"
            );

            if (user.getFailedLoginAttempts()
                    >= MAX_FAILED_ATTEMPTS) {

                user.lockUntil(
                        OffsetDateTime.now()
                                .plusMinutes(LOCK_MINUTES)
                );

                securityEventService.record(
                        "ACCOUNT_LOCKED",
                        user.getId(),
                        user.getEmail(),
                        sourceIp,
                        requestId,
                        "FAILURE",
                        "TOO_MANY_FAILED_ATTEMPTS"
                );
            }

            throw new AuthenticationFailedException(
                    "Invalid email or password"
            );
        }

        user.resetFailedLoginAttempts();

        String token = jwtService.issueToken(
                user.getId(),
                user.getRole()
        );

        securityEventService.record(
                "LOGIN_SUCCESS",
                user.getId(),
                user.getEmail(),
                sourceIp,
                requestId,
                "SUCCESS",
                null
        );

        return new LoginResponse(
                user.getId(),
                user.getEmail(),
                user.getRole(),
                "Login successful",
                token,
                "Bearer",
                jwtProperties.accessTokenTtlSeconds()
        );
    }
}
