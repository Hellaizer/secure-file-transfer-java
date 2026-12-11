package sft;

import java.nio.file.*;
import java.util.*;
import java.io.*;

/** Creates keys locally with the keytool supplied with the Java runtime. */
public class Setup {
    static void run(char[] pass, String... args) throws Exception {
        String exe = System.getProperty("os.name").startsWith("Windows")
                ? "keytool.exe" : "keytool";
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"),"bin",exe).toString());
        cmd.addAll(List.of(args));
        cmd.addAll(List.of("-storetype","PKCS12","-storepass:env","SFT_KEYTOOL_PASS"));
        ProcessBuilder pb = new ProcessBuilder(cmd).inheritIO();
        pb.environment().put("SFT_KEYTOOL_PASS",new String(pass));
        if (pb.start().waitFor() != 0) throw new IOException("Ошибка keytool");
    }

    static void create(Path dir, String alias, String algorithm, char[] pass,
                       String... options) throws Exception {
        String store = dir.resolve(alias + ".p12").toString();
        List<String> args = new ArrayList<>(List.of("-genkeypair","-alias",alias,
            "-keystore",store,"-keyalg",algorithm,"-validity","365",
            "-dname","CN=SFT-" + alias));
        args.addAll(List.of(options));
        run(pass,args.toArray(String[]::new));
        run(pass,"-exportcert","-alias",alias,"-keystore",store,"-file",
                dir.resolve(alias + ".cer").toString());
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2 || !(args[0].equals("client") || args[0].equals("server")))
            throw new IllegalArgumentException("Setup client DIR | server DIR [SAN]");
        Path dir = Path.of(args[1]);
        char[] pass = Keys.password();
        try {
            if (pass.length < 8) throw new IOException("Минимум 8 символов пароля");
            Files.createDirectory(dir);
            if (args[0].equals("client")) {
                create(dir,"ed","Ed25519",pass);
                create(dir,"rsa","RSA",pass,"-keysize","3072");
            } else {
                String san = args.length == 3 ? args[2] : "dns:localhost,ip:127.0.0.1";
                create(dir,"server","EC",pass,"-groupname","secp256r1","-ext",
                        "SAN=" + san,"-ext","EKU=serverAuth");
            }
        } finally { Arrays.fill(pass,'\0'); }
    }
}