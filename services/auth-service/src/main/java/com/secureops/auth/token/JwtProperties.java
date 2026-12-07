package com.secureops.auth.token;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "secureops.jwt")
public record JwtProperties(long accessTokenTtlSeconds) {

    public JwtProperties {
        if (accessTokenTtlSeconds <= 0) {
            throw new IllegalArgumentException(
                    "JWT access token lifetime must be positive"
            );
        }
    }
}