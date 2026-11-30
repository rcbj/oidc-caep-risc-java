// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.MemorySessionIndex;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The shared stores under concurrent add, remove, find and iterate: no
 * exception, no lost entry and nothing left behind.
 */
class ConcurrencyStoresTest {
    private static final long RUN_MS = 1500;

    @Test
    void concurrencyTheSessionIndexUnderSignInsSignOutsAndEvents() throws Exception {
        MemorySessionIndex index = new MemorySessionIndex();
        AtomicInteger errors = new AtomicInteger();
        AtomicInteger lost = new AtomicInteger();
        AtomicInteger crossed = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(11);
        CyclicBarrier barrier = new CyclicBarrier(11);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            int me = t;
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                long end = System.currentTimeMillis() + RUN_MS;
                int i = 0;
                while (System.currentTimeMillis() < end) {
                    String id = "s" + me + "-" + (i++);
                    Map<String, Object> session = new LinkedHashMap<>();
                    session.put("localId", id);
                    session.put("person", "p" + me);
                    session.put("email", "p" + me + "@example.com");
                    session.put("idpSession", "idp-" + id);
                    try {
                        index.add(session);
                        if (!index.byIdpSession("idp-" + id).equals(List.of(id))) lost.incrementAndGet();
                        for (String found : index.byPerson("p" + me)) {
                            if (!found.startsWith("s" + me + "-")) crossed.incrementAndGet();
                        }
                        if (index.take(id) == null) lost.incrementAndGet();
                    } catch (RuntimeException err) {
                        errors.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        for (int t = 0; t < 3; t++) {
            int me = t;
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                long end = System.currentTimeMillis() + RUN_MS;
                while (System.currentTimeMillis() < end) {
                    try {
                        index.live();
                        index.byPerson("p" + me);
                        index.byEmail("p" + me + "@example.com");
                    } catch (RuntimeException err) {
                        errors.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        for (Future<?> future : futures) future.get(30, TimeUnit.SECONDS);
        pool.shutdown();
        assertEquals(0, errors.get(), "exceptions");
        assertEquals(0, lost.get(), "sessions missing right after add, or gone before take");
        assertEquals(0, crossed.get(), "a person's lookup found another person's session");
        assertEquals(List.of(), index.live());
    }

    @Test
    void concurrencyTheSessionStoreUnderPutGetRemove() throws Exception {
        MemorySessionStore store = new MemorySessionStore();
        AtomicInteger problems = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CyclicBarrier barrier = new CyclicBarrier(8);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            int me = t;
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                long end = System.currentTimeMillis() + RUN_MS;
                int i = 0;
                while (System.currentTimeMillis() < end) {
                    String id = "t" + me + "-" + (i++);
                    store.put(id, new SessionTokens("user-" + me, "at", "Bearer", "rt", "id", 0, "openid"));
                    SessionTokens got = store.get(id);
                    if (got == null || !("user-" + me).equals(got.subject())) problems.incrementAndGet();
                    store.remove(id);
                    if (store.get(id) != null) problems.incrementAndGet();
                }
                return null;
            }));
        }
        for (Future<?> future : futures) future.get(30, TimeUnit.SECONDS);
        pool.shutdown();
        assertEquals(0, problems.get());
        assertEquals(0, store.size());
    }
}
