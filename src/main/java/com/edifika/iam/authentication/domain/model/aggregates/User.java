package com.edifika.iam.authentication.domain.model.aggregates;

import com.edifika.iam.authentication.domain.model.entities.Role;
import com.edifika.iam.authentication.domain.model.valueobjects.DocumentType;
import com.edifika.iam.authentication.domain.model.valueobjects.Roles;
import com.edifika.iam.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import jakarta.persistence.*;
import lombok.Getter;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Aggregate principal del módulo IAM.
 * Representa a un usuario registrado en Edifika con su rol y estado.
 */
@Getter
@Entity
public class User extends AuditableAbstractAggregateRoot<User> {

    private String fullName;
    private String email;
    private String passwordHash;
    private String phone;
    private String status;

    @Enumerated(EnumType.STRING)
    private DocumentType documentType;

    private String documentNumber;

    /** Administrador que creo la cuenta (residentes). Nulo en administradores registrados por si mismos. */
    private Long createdBy;
    /** Suscripcion Premium vigente hasta esta fecha (inclusive). */
    private java.time.LocalDate premiumUntil;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    private Set<Role> roles;

    protected User() {
        super();
        this.roles = new HashSet<>();
    }

    public User(String fullName, String email, String passwordHash,
                String phone, DocumentType documentType,
                String documentNumber, List<Role> roles) {
        this.fullName = fullName;
        this.email = email;
        this.passwordHash = passwordHash;
        this.phone = phone;
        this.documentType = documentType;
        this.documentNumber = documentNumber;
        this.roles = new HashSet<>();
        this.status = "ACTIVE";
        addRoles(roles);
    }


    public void changePassword(String newPassword) { this.passwordHash = newPassword; }
    public void updateFullName(String fullName) { this.fullName = fullName; }
    public void updateEmail(String email) { this.email = email; }
    public void updatePhone(String phone) { this.phone = phone; }
    public void updateDocumentType(DocumentType documentType) { this.documentType = documentType; }
    public void updateDocumentNumber(String documentNumber) { this.documentNumber = documentNumber; }

    public void addRoles(List<Role> roles) {
        this.roles.addAll(Role.validateRoleSet(roles));
    }

    public boolean hasRole(Roles role) {
        return this.roles.stream().anyMatch(r -> r.getName() == role);
    }

    private java.time.LocalDateTime lastLoginAt;

    public void loggedIn() { this.lastLoginAt = java.time.LocalDateTime.now(); }

    public void createdByAdmin(Long adminId) { this.createdBy = adminId; }
    public void setPremiumUntil(java.time.LocalDate until) { this.premiumUntil = until; }

    // activar usuario - residential management
    public void activate() { this.status = "ACTIVE"; }
    // desactivar usuario moroso - residential management
    public void deactivate() { this.status = "INACTIVE"; }

}