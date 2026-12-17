package com.secureops.auth.auth;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import jakarta.validation.ConstraintViolation;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthRequestValidationTest {

    private static ValidatorFactory factory;
    private static Validator validator;
    private static final String EMAIL = "synthetic@example.invalid";
    private static final String PASSWORD = "a".repeat(12);

    @BeforeAll
    static void setUp() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void tearDown() {
        factory.close();
    }

    private static <T> void assertInvalid(T request, String field, String annotation) {
        var violations = validator.validate(request);
        assertTrue(violations.stream().anyMatch(v ->
                v.getPropertyPath().toString().equals(field)
                        && v.getConstraintDescriptor().getAnnotation()
                        .annotationType().getSimpleName().equals(annotation)),
                () -> "Expected " + field + " to violate " + annotation);
        assertTrue(violations.stream().map(ConstraintViolation::getPropertyPath)
                .allMatch(p -> p.toString().equals(field)));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void rejectsMissingOrBlankEmail(String email) {
        assertInvalid(new LoginRequest(email, PASSWORD), "email", "NotBlank");
        assertInvalid(new RegisterRequest(email, PASSWORD), "email", "NotBlank");
    }

    @ParameterizedTest
    @ValueSource(strings = {"not-an-email", "@example.invalid", "user@"})
    void rejectsMalformedEmail(String email) {
        assertInvalid(new LoginRequest(email, PASSWORD), "email", "Email");
        assertInvalid(new RegisterRequest(email, PASSWORD), "email", "Email");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void rejectsMissingOrBlankPassword(String password) {
        assertInvalid(new LoginRequest(EMAIL, password), "password", "NotBlank");
        assertInvalid(new RegisterRequest(EMAIL, password), "password", "NotBlank");
    }

    @ParameterizedTest
    @ValueSource(ints = {11, 129})
    void rejectsRegistrationPasswordOutsideBounds(int length) {
        assertInvalid(new RegisterRequest(EMAIL, "a".repeat(length)), "password", "Size");
    }

    @ParameterizedTest
    @ValueSource(ints = {12, 128})
    void acceptsRegistrationPasswordAtBounds(int length) {
        assertTrue(validator.validate(new RegisterRequest(EMAIL, "a".repeat(length))).isEmpty());
    }

    @Test
    void acceptsValidLoginWithoutApplyingRegistrationLengthRule() {
        assertTrue(validator.validate(new LoginRequest(EMAIL, "x")).isEmpty());
        assertTrue(validator.validate(new LoginRequest(EMAIL, PASSWORD)).isEmpty());
    }
}
