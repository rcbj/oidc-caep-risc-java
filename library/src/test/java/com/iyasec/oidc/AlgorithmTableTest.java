// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.crypto.AlgorithmTable;
import com.iyasec.oidc.crypto.Provider;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The algorithm table: every accepted algorithm has a row and nothing else does, every
 * IYA row names the release expected to support it (the migration checklist), and
 * docs/algorithms.md names the same provider for every algorithm.
 */
class AlgorithmTableTest {
    private static Set<String> accepted() {
        Set<String> out = new LinkedHashSet<>(JwsAlgorithms.ASYMMETRIC);
        out.addAll(List.of("HS256", "HS384", "HS512"));
        out.addAll(Jwe.KEY_MANAGEMENT);
        out.addAll(Jwe.CONTENT);
        return out;
    }

    @Test
    void everyIyaRowNamesTheReleaseExpectedToSupportIt() {
        List<String> checklist = new ArrayList<>();
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) {
            if (row.provider() == Provider.IYA) {
                assertTrue(row.expectedIn() != null && !row.expectedIn().isBlank(), row.name());
                checklist.add(row.kind() + " " + row.name() + (row.curve() == null ? "" : " (" + row.curve() + ")") + ": " + row.expectedIn());
            } else {
                assertEquals(null, row.expectedIn(), row.name());
            }
        }
        // The migration checklist, in the test log.
        System.out.println("IYA rows waiting for a standard library release:\n  " + String.join("\n  ", checklist));
        assertTrue(checklist.size() > 0);
    }

    @Test
    void everyAcceptedAlgorithmHasARowAndEveryRowIsAccepted() {
        Set<String> names = new LinkedHashSet<>();
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) names.add(row.name());
        Set<String> missing = new LinkedHashSet<>(accepted());
        missing.removeAll(names);
        Set<String> extra = new LinkedHashSet<>(names);
        extra.removeAll(accepted());
        assertEquals(Set.of(), missing, "accepted without a row");
        assertEquals(Set.of(), extra, "a row for an algorithm that is not accepted");
        for (String alg : JwsAlgorithms.ASYMMETRIC) assertTrue(AlgorithmTable.jws(alg) != null, alg);
        for (String alg : Jwe.KEY_MANAGEMENT) assertTrue(AlgorithmTable.jweAlg(alg, null) != null, alg);
        for (String enc : Jwe.CONTENT) assertTrue(AlgorithmTable.jweEnc(enc) != null, enc);
    }

    @Test
    void theDocumentNamesTheSameProviderAsTheTable() throws Exception {
        String doc = Files.readString(Path.of("../docs/algorithms.md"));
        Pattern signature = Pattern.compile("^\\| `([^`]+)` \\| [^|]+ \\| [^|]+ \\| (Nimbus|iya) \\|", Pattern.MULTILINE);
        Pattern encryption = Pattern.compile("^\\| `([^`]+)` \\| ([^|]+) \\| (Nimbus|iya) \\| [^|]*\\|$", Pattern.MULTILINE);
        Set<String> documented = new LinkedHashSet<>();
        List<String> wrong = new ArrayList<>();
        Matcher m = signature.matcher(doc);
        while (m.find()) {
            AlgorithmTable.Row row = AlgorithmTable.jws(m.group(1));
            documented.add(m.group(1));
            if (row == null || !provider(row).equals(m.group(2))) wrong.add(m.group(0));
        }
        m = encryption.matcher(doc);
        while (m.find()) {
            String kind = m.group(2);
            String curve = kind.contains("X25519") ? "X25519" : kind.contains("X448") ? "X448" : null;
            AlgorithmTable.Row row = kind.startsWith("content") ? AlgorithmTable.jweEnc(m.group(1)) : AlgorithmTable.jweAlg(m.group(1), curve);
            documented.add(m.group(1));
            if (row == null || !provider(row).equals(m.group(3))) wrong.add(m.group(0));
        }
        assertEquals(List.of(), wrong, "docs/algorithms.md names another provider");
        Set<String> undocumented = new LinkedHashSet<>(accepted());
        undocumented.removeAll(documented);
        assertEquals(Set.of(), undocumented, "docs/algorithms.md names no provider for these");
    }

    private static String provider(AlgorithmTable.Row row) {
        return row.provider() == Provider.STANDARD ? "Nimbus" : "iya";
    }
}
