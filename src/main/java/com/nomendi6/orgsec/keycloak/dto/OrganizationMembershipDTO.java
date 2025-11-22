package com.nomendi6.orgsec.keycloak.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * DTO for Organization membership data.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class OrganizationMembershipDTO {

    @JsonProperty("organizationId")
    private Long organizationId;

    @JsonProperty("companyId")
    private Long companyId;

    @JsonProperty("pathId")
    private String pathId;

    @JsonProperty("positionRoleIds")
    private List<Long> positionRoleIds;

    public OrganizationMembershipDTO() {
    }

    public Long getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(Long organizationId) {
        this.organizationId = organizationId;
    }

    public Long getCompanyId() {
        return companyId;
    }

    public void setCompanyId(Long companyId) {
        this.companyId = companyId;
    }

    public String getPathId() {
        return pathId;
    }

    public void setPathId(String pathId) {
        this.pathId = pathId;
    }

    public List<Long> getPositionRoleIds() {
        return positionRoleIds;
    }

    public void setPositionRoleIds(List<Long> positionRoleIds) {
        this.positionRoleIds = positionRoleIds;
    }
}
