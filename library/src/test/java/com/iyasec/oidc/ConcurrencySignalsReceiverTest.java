// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.Events;
import com.iyasec.oidc.ssf.MemorySessionIndex;
import com.iyasec.oidc.ssf.SignalsReceiver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Shared Signals receiver shared by request threads and its poll thread,
 * against the stub transmitter of {@link SignalsReceiverTest}.
 */
class ConcurrencySignalsReceiverTest {
    static ExecutorService pool;

    @BeforeAll
    static void up() throws Exception {
        SignalsReceiverTest.up();
        pool = Executors.newCachedThreadPool();
    }

    @AfterAll
    static void down() {
        pool.shutdownNow();
        SignalsReceiverTest.down();
    }

    static void together(List<Callable<Object>> tasks) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(tasks.size());
        List<Future<Object>> futures = new ArrayList<>();
        for (Callable<Object> task : tasks) {
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return task.call();
            }));
        }
        for (Future<Object> future : futures) future.get(60, TimeUnit.SECONDS);
    }

    static SignalsReceiver receiver(List<String> ended) {
        return receiver(ended, new MemorySessionIndex());
    }

    static SignalsReceiver receiver(List<String> ended, MemorySessionIndex index) {
        return SignalsReceiver.builder(SignalsReceiverTest.stub.base, (ids, event) -> ended.addAll(ids))
                .sessionIndex(index)
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
    }

    static long pollThreads() {
        return Thread.getAllStackTraces().keySet().stream().filter(thread -> "ssf-poll".equals(thread.getName()) && thread.isAlive()).count();
    }

    static long subjectCalls(String path, String person) {
        return SignalsReceiverTest.stub.subjectCalls.stream()
                .filter(call -> path.equals(call.get("path")) && Jsons.write(call.get("body")).contains("urn:uuid:" + person + "\""))
                .count();
    }

    @Test
    void concurrencyASessionRevokedEventEndsOnlyThatPersonsSessions() throws Exception {
        List<String> ended = new CopyOnWriteArrayList<>();
        SignalsReceiver receiver = receiver(ended);
        receiver.start();
        try {
            List<Callable<Object>> signIns = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                int me = i;
                signIns.add(() -> {
                    receiver.track(SignalsReceiverTest.session("R-" + me + "-a", "revokee-" + me, "IDP-R-" + me + "-a"));
                    receiver.track(SignalsReceiverTest.session("R-" + me + "-b", "revokee-" + me, "IDP-R-" + me + "-b"));
                    return null;
                });
            }
            together(signIns);

            // The person: both of revokee-3's sessions, and nobody else's.
            SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"),
                    Map.of("format", "iss_sub", "iss", SignalsReceiverTest.stub.base, "sub", "urn:uuid:revokee-3"), null, SignalsReceiverTest.signing, null, null);
            receiver.pollOnce();
            assertEquals(Set.of("R-3-a", "R-3-b"), new HashSet<>(ended));

            // The person's email: revokee-5's sessions only.
            ended.clear();
            SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"),
                    Map.of("format", "email", "email", "revokee-5@example.com"), null, SignalsReceiverTest.signing, null, null);
            receiver.pollOnce();
            assertEquals(Set.of("R-5-a", "R-5-b"), new HashSet<>(ended));

            // One identity-provider session: that sign-in only.
            ended.clear();
            SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"), SignalsReceiverTest.complex("revokee-6", "IDP-R-6-a"), null, SignalsReceiverTest.signing, null, null);
            receiver.pollOnce();
            assertEquals(List.of("R-6-a"), ended);

            // A session nobody here holds ends nothing.
            ended.clear();
            SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"), SignalsReceiverTest.complex("revokee-7", "IDP-NOBODY"), null, SignalsReceiverTest.signing, null, null);
            SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"),
                    Map.of("format", "iss_sub", "iss", SignalsReceiverTest.stub.base, "sub", "urn:uuid:nobody"), null, SignalsReceiverTest.signing, null, null);
            receiver.pollOnce();
            assertEquals(List.of(), ended);
        } finally {
            receiver.stop();
            for (int i = 0; i < 8; i++) {
                receiver.untrack("R-" + i + "-a");
                receiver.untrack("R-" + i + "-b");
            }
        }
    }

    /**
     * Sign-ins and sign-outs of one person at once: the person is followed
     * (Add Subject not undone) exactly while one of their sign-ins is tracked.
     */
    @Test
    void concurrencyTrackAndUntrackOfOnePersonKeepTheSubscription() throws Exception {
        List<String> ended = new CopyOnWriteArrayList<>();
        MemorySessionIndex index = new MemorySessionIndex();
        SignalsReceiver receiver = receiver(ended, index);
        receiver.start();
        try {
            for (int round = 0; round < 30; round++) {
                String person = "dave-" + round;
                List<Callable<Object>> tasks = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    String localId = "D-" + round + "-" + i;
                    tasks.add(() -> {
                        receiver.track(SignalsReceiverTest.session(localId, person, "IDP-" + localId));
                        return null;
                    });
                    tasks.add(() -> {
                        receiver.untrack(localId);
                        return null;
                    });
                }
                together(tasks);
                long net = subjectCalls("/ssf/subjects:add", person) - subjectCalls("/ssf/subjects:remove", person);
                boolean stillSignedIn = !index.byPerson("urn:uuid:" + person).isEmpty();
                assertEquals(stillSignedIn ? 1 : 0, net, "round " + round + ": the subscription for " + person + " does not match the tracked sign-ins");
                for (int i = 0; i < 4; i++) receiver.untrack("D-" + round + "-" + i);
                net = subjectCalls("/ssf/subjects:add", person) - subjectCalls("/ssf/subjects:remove", person);
                assertEquals(0, net, "round " + round + ": the last sign-out removes the subject");
            }
            // Eight sign-ins of one person at once: one Add Subject.
            List<Callable<Object>> eight = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                String localId = "E-" + i;
                eight.add(() -> {
                    receiver.track(SignalsReceiverTest.session(localId, "erin", "IDP-" + localId));
                    return null;
                });
            }
            together(eight);
            assertEquals(1, subjectCalls("/ssf/subjects:add", "erin"));
            for (int i = 0; i < 8; i++) receiver.untrack("E-" + i);
            assertEquals(1, subjectCalls("/ssf/subjects:remove", "erin"));
        } finally {
            receiver.stop();
        }
    }

    /** Finding 12: concurrent starts make one stream poller, not one each. */
    @Test
    void concurrencyStartIsAtomic() throws Exception {
        for (int round = 0; round < 5; round++) {
            SignalsReceiver receiver = receiver(new CopyOnWriteArrayList<>());
            long before = pollThreads();
            List<Callable<Object>> starts = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                starts.add(() -> {
                    receiver.start();
                    return null;
                });
            }
            together(starts);
            long started = pollThreads() - before;
            receiver.stop();
            assertEquals(1, started, "round " + round + ": poll loops started by eight concurrent start() calls");
        }
    }

    @Test
    void concurrencyPollingWhileStopping() throws Exception {
        for (int round = 0; round < 5; round++) {
            SignalsReceiver receiver = receiver(new CopyOnWriteArrayList<>());
            long before = pollThreads();
            receiver.start();
            List<Throwable> problems = new CopyOnWriteArrayList<>();
            List<Callable<Object>> tasks = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                tasks.add(() -> {
                    for (int n = 0; n < 5; n++) {
                        try {
                            receiver.pollOnce();
                        } catch (RuntimeException err) {
                            problems.add(err);
                        }
                    }
                    return null;
                });
            }
            tasks.add(() -> {
                Thread.sleep(20);
                receiver.stop();
                return null;
            });
            together(tasks);
            assertTrue(problems.isEmpty(), String.valueOf(problems));
            long deadline = System.currentTimeMillis() + 5000;
            while (pollThreads() > before && System.currentTimeMillis() < deadline) Thread.sleep(20);
            assertEquals(before, pollThreads(), "stop() ended the poll loop");
        }
    }
}
