package sft;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.Set;

final class Format {
    static final int MAGIC = 0x53465431;
    static final int TIMEOUT = 15000;
    static final long LIMIT = 64L * 1024 * 1024;
    static final String[] SUITES = {
        "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"
    };
    static final String[] SIGNERS = {"Ed25519", "RSA-PSS"};

    static Signature signature(String name) throws GeneralSecurityException {
        if (name.equals("Ed25519")) return Signature.getInstance("Ed25519");
        if (!name.equals("RSA-PSS")) throw new SignatureException("Неизвестная подпись");
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(new PSSParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, 32, 1));
        return s;
    }

    static String alias(String name) throws IOException {
        if (name.equals("Ed25519")) return "ed";
        if (name.equals("RSA-PSS")) return "rsa";
        throw new IOException("Недопустимый алгоритм подписи");
    }

    static void validate(String name, long size) throws IOException {
        if (size < 0 || size > LIMIT) throw new IOException("Предел размера: 64 МиБ");
        if (name.isBlank() || name.length() > 120 || name.equals(".") ||
            name.endsWith(".") || name.endsWith(" ") ||
            name.matches(".*[\\\\/:*?\"<>|].*") ||
            name.chars().anyMatch(Character::isISOControl))
            throw new IOException("Недопустимое имя файла");
        String base = name.split("\\.", -1)[0].toUpperCase(java.util.Locale.ROOT);
        if (Set.of("CON","PRN","AUX","NUL").contains(base) ||
            base.matches("(COM|LPT)[1-9]")) throw new IOException("Системное имя");
    }

    static byte[] manifest(byte[] challenge, String suite, String signer,
                           String name, long size, byte[] digest) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream d = new DataOutputStream(bytes)) {
            d.writeInt(MAGIC);
            d.write(challenge);
            d.writeUTF(suite);
            d.writeUTF(signer);
            d.writeUTF(name);
            d.writeLong(size);
            d.write(digest);
        }
        return bytes.toByteArray();
    }

    static byte[] copy(InputStream in, OutputStream out, long count) throws Exception {
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[32768];
        while (count > 0) {
            int n = in.read(buffer, 0, (int)Math.min(buffer.length, count));
            if (n < 0) throw new EOFException("Неполное тело файла");
            out.write(buffer, 0, n);
            hash.update(buffer, 0, n);
            count -= n;
        }
        return hash.digest();
    }
}