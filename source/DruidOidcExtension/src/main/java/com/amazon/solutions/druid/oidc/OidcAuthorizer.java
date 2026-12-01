/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.amazon.solutions.druid.oidc;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.druid.java.util.common.logger.Logger;
import org.apache.druid.server.security.Access;
import org.apache.druid.server.security.Action;
import org.apache.druid.server.security.AuthenticationResult;
import org.apache.druid.server.security.Authorizer;
import org.apache.druid.server.security.Resource;

import com.fasterxml.jackson.annotation.JacksonInject;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonTypeName;

import net.minidev.json.JSONArray;

@JsonTypeName("oidc")
public class OidcAuthorizer implements Authorizer {
    private static final Logger logger = new Logger(OidcAuthorizer.class);
    private OidcConfig oidcConfig;
    private RoleProvider roleProvider;

    @JsonCreator
    public OidcAuthorizer(@JacksonInject OidcConfig oidcConfig, @JacksonInject RoleProvider roleProvider) {
        logger.debug("Initialising oidc authoriser");
        this.oidcConfig = oidcConfig;
        this.roleProvider = roleProvider;
    }

    @Override
    public Access authorize(AuthenticationResult authenticationResult, Resource resource, Action action) {

        if (authenticationResult == null) {
            logger.info("OidcAuthorizer: AuthenticationResult is null, denying [%s %s]", action, resource);
            return deny();
        }

        Map<String, Object> authenticationContext = authenticationResult.getContext();

        logger.info("OidcAuthorizer: identity=[%s] authorizerName=[%s] resource=[%s %s/%s]",
                authenticationResult.getIdentity(), authenticationResult.getAuthorizerName(),
                action, resource.getType(), resource.getName());

        if (authenticationContext == null) {
            logger.info("OidcAuthorizer: context is null, denying");
            return deny();
        }

        if (oidcConfig.getGroupClaimName() != null) {
            Object groupClaim = authenticationContext.get(oidcConfig.getGroupClaimName());

            if (groupClaim == null) {
                logger.info("OidcAuthorizer: no group claim '%s' in context, denying", oidcConfig.getGroupClaimName());
                return deny();
            }

            String[] groups = new String[0];

            try {
                if (groupClaim instanceof net.minidev.json.JSONArray) {
                    groups = ((net.minidev.json.JSONArray) groupClaim).toArray(new String[0]);
                } else if (groupClaim instanceof java.util.List) {
                    // pac4j 5.x may deserialize claims as ArrayList<String>
                    @SuppressWarnings("unchecked")
                    java.util.List<String> groupList = (java.util.List<String>) groupClaim;
                    groups = groupList.toArray(new String[0]);
                } else {
                    // fallback: treat as comma-separated string
                    groups = groupClaim.toString().split(",");
                    for (int i = 0; i < groups.length; i++) {
                        groups[i] = groups[i].trim();
                    }
                }
            } catch (ClassCastException | ArrayStoreException exception) {
                // group claim isn't an array, treat it as comma limited string
                logger.debug(
                        "Unable to parse groupClaim %s, received CastException or ArrayException, treating it as comma limited string",
                        groupClaim);
                groups = groupClaim.toString().split((","));

                // trim
                for (int i = 0; i < groups.length; i++) {
                    groups[i] = groups[i].trim();
                }
            }

            logger.info("OidcAuthorizer: groups=%s (type=%s)", java.util.Arrays.toString(groups),
                    groupClaim.getClass().getName());

            ArrayList<Permission> permissions = roleProvider
                    .getPermissions(new ArrayList<>(Arrays.asList(groups)));

            logger.info("OidcAuthorizer: permissions count=%d for groups=%s", permissions.size(), java.util.Arrays.toString(groups));

            for (Permission permission : permissions) {
                if (permissionCheck(resource, action, permission)) {
                    logger.info("OidcAuthorizer: ALLOW identity=[%s] %s %s/%s via permission %s",
                            authenticationResult.getIdentity(), action, resource.getType(), resource.getName(), permission);
                    return allow();
                }
            }

            logger.info("OidcAuthorizer: DENY identity=[%s] %s %s/%s (no matching permission)",
                    authenticationResult.getIdentity(), action, resource.getType(), resource.getName());
            return deny();

        }

        // no group claim name provided in config — deny to be safe
        logger.info("OidcAuthorizer: no groupClaimName configured, denying identity=[%s]",
                authenticationResult.getIdentity());
        return deny();
    }

    private Access allow() {
        return new Access(true);
    }

    private Access deny() {
        return new Access(false);
    }

    private boolean permissionCheck(Resource resource, Action action, Permission permission) {
        if (action != permission.getResourceAction().getAction()) {
            return false;
        }

        Resource permissionResource = permission.getResourceAction().getResource();
        if (!Objects.equals(permissionResource.getType(), resource.getType())) {
            return false;
        }

        Pattern resourceNamePattern = permission.getResourceNamePattern();
        Matcher resourceNameMatcher = resourceNamePattern.matcher(resource.getName());
        return resourceNameMatcher.matches();
    }

}
