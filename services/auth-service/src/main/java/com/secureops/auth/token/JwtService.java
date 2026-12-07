package com.secureops.auth.token;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.UUID;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;

@Service
public class JwtService {

    private final JwtEncoder encoder;
    private final JwtProperties jwtProperties;

    public JwtService(
            RSAPrivateKey privateKey,
            RSAPublicKey publicKey,
            JwtProperties jwtProperties
   ) {
        RSAKey key = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .build();

        this.encoder = new NimbusJwtEncoder(
                new ImmutableJWKSet<>(new JWKSet(key))
        );

        this.jwtProperties = jwtProperties;
    }

    public String issueToken(UUID userId, String role) {
        Instant now = Instant.now();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("secureops-auth")
                .subject(userId.toString())
                .audience(java.util.List.of("secureops-user-service"))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(jwtProperties.accessTokenTtlSeconds()))
                .claim("role", role)
                .build();

        JwsHeader header =
                JwsHeader.with(SignatureAlgorithm.RS256).build();

        return encoder.encode(
                JwtEncoderParameters.from(header, claims)
        ).getTokenValue();
    }
}