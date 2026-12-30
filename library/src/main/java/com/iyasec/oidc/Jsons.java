// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON objects keep the order they were written in.
 *
 * Every document this library reads (tokens, SETs, provider, transmitter and
 * token-endpoint answers, configuration) is nested at most {@link #MAX_DEPTH}
 * deep; a deeper one is refused while it is parsed, so nothing later walks a
 * structure deep enough to exhaust a thread's stack.
 */
public final class Jsons {
    /** The deepest nesting of objects and arrays a document may have. */
    public static final int MAX_DEPTH = 64;

    public static final ObjectMapper MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_DEPTH).build())
            .build());
    private static final TypeReference<Object> ANY = new TypeReference<>() {};

    private Jsons() {}

    public static Object read(String text) {
        try {
            return MAPPER.readValue(text, ANY);
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalArgumentException(err.getMessage(), err);
        }
    }

    public static String write(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalArgumentException(err.getMessage(), err);
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> map(Object value) {
        if (value instanceof Map<?, ?> raw) {
            Map<String, Object> out = new LinkedHashMap<>();
            raw.forEach((key, item) -> out.put(String.valueOf(key), item));
            return out;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> list(Object value) {
        if (value instanceof List<?> raw) return (List<Object>) raw;
        return null;
    }
}
