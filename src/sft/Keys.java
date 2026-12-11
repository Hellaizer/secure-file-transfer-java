package sft;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import javax.net.ssl.*;

final class Keys {
    static char[] password() throws IOException {
        String env = System.getenv("SFT_PASSWORD");
        if (env != null && !env.isEmpty()) return env.toCharArray();
        Console console = System.console();
        if (console == null) throw new IOException("Задайте SFT_PASSWORD или откройте терминал");
        char[] result = console.readPassword("Пароль локального хранилища: ");
        if (result == null) throw new EOFException();
        return result;
    }

    static KeyStore store(Path file, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) { ks.load(in, pass); }
        return ks;
    }

    static X509Certificate cert(Path file) throws Exception {
        try (InputStream in = Files.newInputStream(file)) {
            X509Certificate c = (X509Certificate)
                    CertificateFactory.getInstance("X.509").generateCertificate(in);
            c.checkValidity();
            return c;
        }
    }

    static SSLContext client(Path dir) throws Exception {
        KeyStore trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry("server", cert(dir.resolve("server.cer")));
        TrustManagerFactory tm = TrustManagerFactory.getInstance("PKIX");
        tm.init(trusted);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tm.getTrustManagers(), null);
        return ctx;
    }

    static SSLContext server(Path dir, char[] pass) throws Exception {
        KeyManagerFactory km = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        km.init(store(dir.resolve("server.p12"), pass), pass);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(km.getKeyManagers(), null, null);
        return ctx;
    }
}