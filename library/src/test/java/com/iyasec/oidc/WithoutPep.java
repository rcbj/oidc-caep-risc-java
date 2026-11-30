// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * A class loader without com.iyasec:iya-pep, for the tests of the optional
 * dependency. It defines this library's own classes itself, from the
 * compiled classes, so that they resolve every name through it; every other
 * class comes from the test's class path, except the package's, which is
 * not found, as in an application that never added it.
 */
final class WithoutPep extends ClassLoader {
    private final String prefix;

    WithoutPep(String prefix) {
        super(WithoutPep.class.getClassLoader());
        this.prefix = prefix;
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        synchronized (getClassLoadingLock(name)) {
            if (name.startsWith("com.iyasec.pep.")) throw new ClassNotFoundException(name + " (hidden: iya-pep is not installed)");
            if (!name.startsWith(prefix)) return super.loadClass(name, resolve);
            Class<?> loaded = findLoadedClass(name);
            if (loaded == null) {
                String resource = name.replace('.', '/') + ".class";
                try (InputStream in = getParent().getResourceAsStream(resource)) {
                    if (in == null) throw new ClassNotFoundException(name);
                    byte[] bytes = in.readAllBytes();
                    loaded = defineClass(name, bytes, 0, bytes.length);
                } catch (IOException err) {
                    throw new ClassNotFoundException(name, err);
                }
            }
            if (resolve) resolveClass(loaded);
            return loaded;
        }
    }

    /**
     * The names of the library's compiled classes, but those in {@code pepOnly}
     * (and their nested classes), which are loaded only once a PEP exists.
     */
    static List<String> libraryClasses(Class<?> anchor, Set<String> pepOnly) throws Exception {
        Path classes = Path.of(anchor.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (Stream<Path> files = Files.walk(classes)) {
            return files.filter(f -> f.toString().endsWith(".class"))
                    .map(f -> classes.relativize(f).toString().replace('/', '.').replaceAll("\\.class$", ""))
                    .filter(name -> !name.endsWith("module-info") && !name.endsWith("package-info"))
                    .filter(name -> !pepOnly.contains(name.replaceAll("\\$.*", "")))
                    .sorted().toList();
        }
    }
}
