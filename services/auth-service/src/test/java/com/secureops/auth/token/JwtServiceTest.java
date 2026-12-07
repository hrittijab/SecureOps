package com.secureops.auth.token;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

class JwtServiceTest {

    private KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    @Test
    void shouldUseDefaultTokenLifetime() throws Exception {
        KeyPair keyPair = generateKeyPair();

        JwtProperties properties = new JwtProperties(900);

        JwtService jwtService = new JwtService(
                (RSAPrivateKey) keyPair.getPrivate(),
                (RSAPublicKey) keyPair.getPublic(),
                properties
        );

        JwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey((RSAPublicKey) keyPair.getPublic())
                .build();

        String token = jwtService.issueToken(
                UUID.randomUUID(),
                "USER"
        );

        Jwt jwt = decoder.decode(token);

        assertEquals(
                Duration.ofSeconds(900),
                Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())
        );
    }

    @Test
    void shouldUseCustomTokenLifetime() throws Exception {
        KeyPair keyPair = generateKeyPair();

        JwtProperties properties = new JwtProperties(1800);

        JwtService jwtService = new JwtService(
                (RSAPrivateKey) keyPair.getPrivate(),
                (RSAPublicKey) keyPair.getPublic(),
                properties
        );

        JwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey((RSAPublicKey) keyPair.getPublic())
                .build();

        String token = jwtService.issueToken(
                UUID.randomUUID(),
                "USER"
        );

        Jwt jwt = decoder.decode(token);

        assertEquals(
                Duration.ofSeconds(1800),
                Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())
        );
    }
}