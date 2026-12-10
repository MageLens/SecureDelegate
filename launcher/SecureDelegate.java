// Copyright (c) MageLens

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class SecureDelegate {
    private static final String ENTRY_POINT = "store-snapshot.php";
    private static final List<String> SCRIPTS = List.of(
        ENTRY_POINT,
        "store-snapshot-config.php",
        "store-snapshot-names.php",
        "store-snapshot-restore.php"
    );

    public static void main(String[] args) {
        try {
            System.exit(run(args));
        } catch (IOException error) {
            System.err.println("SecureDelegate could not unpack or start PHP CLI: " + error.getMessage());
            System.exit(1);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            System.exit(130);
        }
    }

    private static int run(String[] args) throws IOException, InterruptedException {
        Path directory = Files.createTempDirectory("securedelegate-");
        // The JVM removes the extracted files before their directory on exit.
        directory.toFile().deleteOnExit();
        for (String script : SCRIPTS) {
            Path file = directory.resolve(script);
            file.toFile().deleteOnExit();
            try (InputStream resource = SecureDelegate.class.getResourceAsStream("/php/" + script)) {
                if (resource == null) {
                    throw new IOException("Missing bundled file " + script);
                }
                Files.copy(resource, file);
            }
        }

        List<String> command = new ArrayList<>();
        command.add("php");
        command.add(directory.resolve(ENTRY_POINT).toString());
        command.addAll(Arrays.asList(args));
        Process php = new ProcessBuilder(command).inheritIO().start();
        try {
            return php.waitFor();
        } catch (InterruptedException error) {
            php.destroy();
            throw error;
        }
    }
}
