package com.surendra.oidc.domain;

import jakarta.validation.constraints.NotBlank;

/**
 * An issue tracked by this service. Stands in for whatever domain object your
 * real API protects — the point of this project is the security config, not this.
 */
public record Issue(String id, @NotBlank String title, String status) {
}
