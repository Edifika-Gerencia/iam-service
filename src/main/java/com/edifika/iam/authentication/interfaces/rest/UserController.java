package com.edifika.iam.authentication.interfaces.rest;

import com.edifika.iam.authentication.domain.model.aggregates.User;
import com.edifika.iam.authentication.domain.model.valueobjects.Roles;
import com.edifika.iam.authentication.infrastructure.authorization.sfs.model.UserDetailsImpl;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import com.edifika.iam.authentication.domain.model.commands.DeleteUserCommand;
import com.edifika.iam.authentication.domain.model.queries.GetAllUsersQuery;
import com.edifika.iam.authentication.domain.model.queries.GetUserByIdQuery;
import com.edifika.iam.authentication.domain.services.UserCommandService;
import com.edifika.iam.authentication.domain.services.UserQueryService;
import com.edifika.iam.authentication.interfaces.rest.resources.UpdateUserResource;
import com.edifika.iam.authentication.interfaces.rest.resources.UserResource;
import com.edifika.iam.authentication.interfaces.rest.transform.UpdateUserCommandFromResourceAssembler;
import com.edifika.iam.authentication.interfaces.rest.transform.UserResourceFromEntityAssembler;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import java.util.List;

/**
 * Controlador REST para la gestión de usuarios.
 * Permite listar, obtener, actualizar y eliminar usuarios.
 */
@RestController
@RequestMapping(value = "/api/v1/users", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Users", description = "Endpoints de gestión de usuarios")
public class UserController {

    private static final Logger LOGGER = LoggerFactory.getLogger(UserController.class);
    private final UserQueryService userQueryService;
    private final UserCommandService userCommandService;

    private final com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.RoleRepository roleRepository;
    private final com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.UserRepository userRepository;

    public UserController(UserQueryService userQueryService, UserCommandService userCommandService,
                          com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.RoleRepository roleRepository,
                          com.edifika.iam.authentication.infrastructure.persistence.jpa.repositories.UserRepository userRepository) {
        this.userQueryService = userQueryService;
        this.userCommandService = userCommandService;
        this.roleRepository = roleRepository;
        this.userRepository = userRepository;
    }

    /** El administrador crea las cuentas de sus propietarios e inquilinos; el titular, ademas, las de sus co-administradores. */
    @PostMapping
    @PreAuthorize("hasAuthority('ADMIN')")
    public ResponseEntity<?> createUser(@RequestBody com.edifika.iam.authentication.interfaces.rest.resources.SignUpResource resource,
                                        @AuthenticationPrincipal UserDetailsImpl me) {
        var allowed = isTitular(me) ? List.of("OWNER", "TENANT", "ADMIN") : List.of("OWNER", "TENANT");
        if (resource.roles() == null || resource.roles().size() != 1 || !allowed.contains(resource.roles().get(0)))
            return ResponseEntity.status(403).body("No puedes crear una cuenta con ese rol");
        try {
            var command = com.edifika.iam.authentication.interfaces.rest.transform.SignUpCommandFromResourceAssembler
                    .toCommandFromResource(resource, roleRepository);
            var user = userCommandService.handle(command).orElseThrow();
            user.createdByAdmin(accountId(me));
            return ResponseEntity.status(201).body(UserResourceFromEntityAssembler.toResourceFromEntity(userRepository.save(user)));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }
    }

    /** Activa o desactiva una cuenta (ej. residente moroso o que se mudo). */
    @PatchMapping("/{id}/status")
    @PreAuthorize("hasAnyAuthority('ADMIN','SUPERADMIN')")
    public ResponseEntity<?> changeStatus(@PathVariable Long id, @RequestParam boolean active, @AuthenticationPrincipal UserDetailsImpl me) {
        var user = userRepository.findById(id);
        if (user.isEmpty() || id.equals(me.getId()) || !canManage(me, user.get())) return ResponseEntity.notFound().build();
        if (active) user.get().activate(); else user.get().deactivate();
        return ResponseEntity.ok(UserResourceFromEntityAssembler.toResourceFromEntity(userRepository.save(user.get())));
    }

    /** Superadmin: ve a todos. Administrador: solo su cuenta y las que el creo. */
    @GetMapping
    @PreAuthorize("hasAnyAuthority('ADMIN','SUPERADMIN')")
    public ResponseEntity<List<UserResource>> getAllUsers(@AuthenticationPrincipal UserDetailsImpl me) {
        var resources = userQueryService.handle(new GetAllUsersQuery()).stream()
                .filter(x -> canManage(me, x))
                .map(UserResourceFromEntityAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    /** La cuenta a la que pertenece un administrador: la suya (titular) o la de quien lo invito (co-administrador). */
    private Long accountId(UserDetailsImpl me) {
        return userRepository.findById(me.getId()).map(User::getCreatedBy).orElse(me.getId());   // map() vacio si no tiene creador
    }

    private boolean isTitular(UserDetailsImpl me) {
        return accountId(me).equals(me.getId());
    }

    private boolean canManage(UserDetailsImpl me, User target) {
        boolean superadmin = me.getAuthorities().stream().anyMatch(g -> g.getAuthority().equals("SUPERADMIN"));
        if (superadmin || me.getId().equals(target.getId())) return true;
        // un co-administrador gestiona residentes, nunca a otros administradores
        return accountId(me).equals(target.getCreatedBy()) && (!target.hasRole(Roles.ADMIN) || isTitular(me));
    }

    private boolean owns(Long id, UserDetailsImpl me) {
        return userRepository.findById(id).map(x -> canManage(me, x)).orElse(false);
    }

    @GetMapping("/{id}")
    public ResponseEntity<UserResource> getUserById(@PathVariable Long id, @AuthenticationPrincipal UserDetailsImpl me) {
        if (!owns(id, me)) return ResponseEntity.status(403).build();
        var user = userQueryService.handle(new GetUserByIdQuery(id));
        if (user.isEmpty()) {
            LOGGER.warn("Usuario no encontrado con ID: {}", id);
            return ResponseEntity.notFound().build();
        }
        LOGGER.info("Usuario encontrado con ID: {}", id);
        return ResponseEntity.ok(UserResourceFromEntityAssembler.toResourceFromEntity(user.get()));
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> updateUser(@PathVariable Long id, @RequestBody UpdateUserResource resource,
                                        @AuthenticationPrincipal UserDetailsImpl me) {
        if (!owns(id, me)) return ResponseEntity.status(403).build();
        try {
            var currentUser = userQueryService.handle(new GetUserByIdQuery(id));
            if (currentUser.isEmpty()) {
                LOGGER.warn("Usuario no encontrado con ID: {}", id);
                return ResponseEntity.notFound().build();
            }
            var command = UpdateUserCommandFromResourceAssembler
                    .toCommandFromResource(resource, currentUser.get());
            var user = userCommandService.handle(command, id);
            if (user.isEmpty()) {
                LOGGER.warn("No se pudo actualizar el usuario con ID: {}", id);
                return ResponseEntity.badRequest().build();
            }
            LOGGER.info("Usuario actualizado exitosamente con ID: {}", id);
            return ResponseEntity.ok(UserResourceFromEntityAssembler.toResourceFromEntity(user.get()));
        } catch (IllegalArgumentException e) {
            LOGGER.error("Validacion fallida al actualizar usuario {}: {}", id, e.getMessage());
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            LOGGER.error("Error al actualizar usuario con ID {}: {}", id, e.getMessage());
            return ResponseEntity.badRequest().body("Error al actualizar el usuario");
        }
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ADMIN','SUPERADMIN')")
    public ResponseEntity<Void> deleteUser(@PathVariable Long id, @AuthenticationPrincipal UserDetailsImpl me) {
        if (id.equals(me.getId()) || !owns(id, me)) return ResponseEntity.status(403).build();
        try {
            userCommandService.handle(new DeleteUserCommand(id));
            LOGGER.info("Usuario eliminado exitosamente con ID: {}", id);
            return ResponseEntity.noContent().build();
        } catch (Exception e) {
            LOGGER.error("Error al eliminar usuario con ID {}: {}", id, e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }
}