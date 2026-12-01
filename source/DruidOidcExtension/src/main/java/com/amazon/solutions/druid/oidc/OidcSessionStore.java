/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.amazon.solutions.druid.oidc;

import org.apache.commons.io.IOUtils;
import org.apache.druid.crypto.CryptoService;
import org.apache.druid.java.util.common.StringUtils;
import org.apache.druid.java.util.common.logger.Logger;
import org.pac4j.core.context.Cookie;
import org.pac4j.core.context.WebContext;
import org.pac4j.core.context.WebContextHelper;
import org.pac4j.core.context.session.SessionStore;
import org.pac4j.core.exception.TechnicalException;
import org.pac4j.core.profile.CommonProfile;
import org.pac4j.core.util.serializer.JavaSerializer;
import org.pac4j.core.util.Pac4jConstants;

import javax.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.Serializable;
import java.util.Map;
import java.util.UUID;
import java.util.Optional;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public class OidcSessionStore implements SessionStore {

    private static final Logger LOGGER = new Logger(OidcSessionStore.class);
    public static final String PAC4J_SESSION_PREFIX = "pac4j.session.";

    private final JavaSerializer javaSerializer;
    private final CryptoService cryptoService;

    public OidcSessionStore(String cookiePassphrase) {
        javaSerializer = new JavaSerializer();
        cryptoService = new CryptoService(
                cookiePassphrase,
                "AES", "CBC", "PKCS5Padding",
                "PBKDF2WithHmacSHA256",
                8, 65536, 128);
    }

    private static final String SESSION_ID_COOKIE = PAC4J_SESSION_PREFIX + "sessionId";

    @Override
    public Optional<String> getSessionId(WebContext context, boolean createSession) {
        // pac4j 5.x requires a non-empty session ID for the callback flow.
        // We store it in a cookie so it persists across the OIDC redirect.
        final Cookie existing = WebContextHelper.getCookie(context, SESSION_ID_COOKIE);
        if (existing != null && existing.getValue() != null && !existing.getValue().isEmpty()) {
            return Optional.of(existing.getValue());
        }
        if (createSession) {
            String sessionId = UUID.randomUUID().toString();
            Cookie cookie = new Cookie(SESSION_ID_COOKIE, sessionId);
            cookie.setDomain("");
            cookie.setHttpOnly(true);
            cookie.setSecure(WebContextHelper.isHttpsOrSecure(context));
            cookie.setPath("/");
            cookie.setMaxAge(3600);
            context.addResponseCookie(cookie);
            return Optional.of(sessionId);
        }
        return Optional.empty();
    }

    @Override
    public Optional<Object> get(WebContext context, String key) {
        final Cookie cookie = WebContextHelper.getCookie(context, PAC4J_SESSION_PREFIX + key);
        Object value = null;
        if (cookie != null) {
            value = uncompressDecryptBase64(cookie.getValue());
        }
        LOGGER.debug("Get from session: [%s] = [%s]", key, value);
        return Optional.ofNullable(value);
    }

    @Override
    public void set(WebContext context, String key, @Nullable Object value) {
        Cookie cookie;
        if (value == null) {
            cookie = new Cookie(PAC4J_SESSION_PREFIX + key, null);
        } else {
            if (key.contentEquals(Pac4jConstants.USER_PROFILES)) {
                clearUserProfile(value);
            }
            LOGGER.debug("Save in session: [%s] = [%s]", key, value);
            cookie = new Cookie(PAC4J_SESSION_PREFIX + key, compressEncryptBase64(value));
        }
        cookie.setDomain("");
        cookie.setHttpOnly(true);
        cookie.setSecure(WebContextHelper.isHttpsOrSecure(context));
        cookie.setPath("/");
        cookie.setMaxAge(3600);
        context.addResponseCookie(cookie);
    }

    @Override
    public boolean destroySession(WebContext context) {
        return false;
    }

    @Override
    public Optional<Object> getTrackableSession(WebContext context) {
        return Optional.empty();
    }

    @Override
    public Optional<SessionStore> buildFromTrackableSession(WebContext context, Object trackableSession) {
        return Optional.empty();
    }

    @Override
    public boolean renewSession(WebContext context) {
        return false;
    }

    @Nullable
    private String compressEncryptBase64(final Object o) {
        if (o == null || "".equals(o) || (o instanceof Map<?, ?> && ((Map<?, ?>) o).isEmpty())) {
            return null;
        }
        byte[] bytes = javaSerializer.serializeToBytes((Serializable) o);
        bytes = compress(bytes);
        if (bytes.length > 3000) {
            LOGGER.warn("Cookie too big, it might not be properly set");
        }
        return StringUtils.encodeBase64String(cryptoService.encrypt(bytes));
    }

    @Nullable
    private Serializable uncompressDecryptBase64(final String v) {
        if (v != null && !v.isEmpty()) {
            byte[] bytes = StringUtils.decodeBase64String(v);
            if (bytes != null) {
                return (Serializable) javaSerializer.deserializeFromBytes(unCompress(cryptoService.decrypt(bytes)));
            }
        }
        return null;
    }

    private byte[] compress(final byte[] data) {
        try (ByteArrayOutputStream byteStream = new ByteArrayOutputStream(data.length);
             GZIPOutputStream gzip = new GZIPOutputStream(byteStream)) {
            gzip.write(data);
            gzip.finish();
            return byteStream.toByteArray();
        } catch (IOException ex) {
            throw new TechnicalException(ex);
        }
    }

    private byte[] unCompress(final byte[] data) {
        try (ByteArrayInputStream inputStream = new ByteArrayInputStream(data);
             GZIPInputStream gzip = new GZIPInputStream(inputStream)) {
            return IOUtils.toByteArray(gzip);
        } catch (IOException ex) {
            throw new TechnicalException(ex);
        }
    }

    private Object clearUserProfile(final Object value) {
        if (value instanceof Map<?, ?>) {
            @SuppressWarnings("unchecked")
            final Map<String, CommonProfile> profiles = (Map<String, CommonProfile>) value;
            profiles.forEach((name, profile) -> profile.removeLoginData());
            return profiles;
        } else {
            final CommonProfile profile = (CommonProfile) value;
            profile.removeLoginData();
            return profile;
        }
    }
}
