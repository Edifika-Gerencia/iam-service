package com.edifika.iam.authentication.application.internal.eventhandlers;

import com.edifika.iam.authentication.domain.model.commands.SeedRolesCommand;

import com.edifika.iam.authentication.domain.services.RoleCommandService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import java.sql.Timestamp;

/**
 * Manejador de eventos que se ejecuta al iniciar la aplicación.
 * Inicializa los roles por defecto en la base de datos.
 */
@Service
public class ApplicationReadyEventHandler {

    private final RoleCommandService roleCommandService;
    private static final Logger LOGGER = LoggerFactory.getLogger(ApplicationReadyEventHandler.class);

    private final com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.UserRepository userRepository;
    private final com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.RoleRepository roleRepository;
    private final com.edifika.iam.authentication.application.internal.outboundservices.hashing.HashingService hashingService;

    @org.springframework.beans.factory.annotation.Value("${edifika.bootstrap.admin.email}")
    private String adminEmail;
    @org.springframework.beans.factory.annotation.Value("${edifika.bootstrap.admin.password}")
    private String adminPassword;

    public ApplicationReadyEventHandler(RoleCommandService roleCommandService,
            com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.UserRepository userRepository,
            com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.RoleRepository roleRepository,
            com.edifika.iam.authentication.application.internal.outboundservices.hashing.HashingService hashingService) {
        this.roleCommandService = roleCommandService;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.hashingService = hashingService;
    }

    @EventListener
    public void onApplicationReady(ApplicationReadyEvent event) {
        var applicationName = event.getApplicationContext().getId();
        LOGGER.info("Verificando si se necesita inicializar roles para {} en {}", applicationName, currentTimestamp());
        roleCommandService.handle(new SeedRolesCommand());
        seedAdmin();
        LOGGER.info("Roles inicializados correctamente para {} en {}", applicationName, currentTimestamp());
    }

    /** Crea el unico superadmin (administrador de todo Edifika) si aun no existe. */
    private void seedAdmin() {
        var superRole = com.edifika.iam.authentication.domain.model.valueobjects.Roles.SUPERADMIN;
        var role = roleRepository.findByName(superRole);
        if (role.isEmpty() || userRepository.existsByEmail(adminEmail)
                || userRepository.findAll().stream().anyMatch(u -> u.hasRole(superRole))) return;
        var admin = new com.edifika.iam.authentication.domain.model.aggregates.User(
                "Super Administrador Edifika", adminEmail, hashingService.encode(adminPassword), "+51900000000",
                com.edifika.iam.authentication.domain.model.valueobjects.DocumentType.DNI, "00000000",
                java.util.List.of(role.get()));
        userRepository.save(admin);
        LOGGER.warn("Superadmin creado: {} (cambia la contrasena)", adminEmail);
    }

    private Timestamp currentTimestamp() {
        return new Timestamp(System.currentTimeMillis());
    }
}
