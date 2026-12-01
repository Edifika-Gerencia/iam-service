package com.edifika.iam.authentication.interfaces.rest.resources;

/**
 * Resource de salida tras autenticación exitosa.
 * Contiene el id, email y token JWT del usuario.
 */
public record AuthenticatedUserResource(Long id, String email, String token, String fullName, java.util.List<String> roles, java.time.LocalDate premiumUntil) {}