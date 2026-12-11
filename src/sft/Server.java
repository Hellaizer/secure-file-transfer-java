package sft;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.net.ssl.*;

public class Server {
    static final SecureRandom RANDOM = new SecureRandom();

    static void receive(SSLSocket sock, Path keys, Path inbox) throws Exception {
        sock.setSoTimeout(Format.TIMEOUT);
        sock.startHandshake();
        DataInputStream in = new DataInputStream(sock.getInputStream());
        DataOutputStream out = new DataOutputStream(sock.getOutputStream());
        byte[] nonce = new byte[32];
        RANDOM.nextBytes(nonce);
        out.write(nonce);
        out.flush();
        Path temp = null;
        String id = UUID.randomUUID().toString();
        try {
            if (in.readInt() != Format.MAGIC) throw new IOException("Версия протокола");
            String signer = in.readUTF();
            String alias = Format.alias(signer);
            String name = in.readUTF();
            long size = in.readLong();
            Format.validate(name,size);
            Signature verifier = Format.signature(signer);
            verifier.initVerify(Keys.cert(keys.resolve(alias+".cer")).getPublicKey());
            temp = Files.createTempFile(inbox,".sft-", ".part");
            byte[] digest;
            try (OutputStream file = Files.newOutputStream(temp)) {
                digest = Format.copy(in,file,size);
            }
            int length = in.readInt();
            if (length != (alias.equals("ed") ? 64 : 384))
                throw new IOException("Неверная длина подписи");
            byte[] sign = new byte[length];
            in.readFully(sign);
            verifier.update(Format.manifest(nonce,sock.getSession().getCipherSuite(),
                    signer,name,size,digest));
            if (!verifier.verify(sign)) throw new SignatureException("Подпись отклонена");
            Files.move(temp,inbox.resolve(id+"_"+name),StandardCopyOption.ATOMIC_MOVE);
            temp = null;
        } catch (Exception ex) {
            try { out.writeBoolean(false); out.flush(); }
            catch (IOException ignored) { /* Соединение уже закрыто. */ }
            throw ex;
        } finally {
            if (temp != null) Files.deleteIfExists(temp);
        }
        out.writeBoolean(true);
        out.writeUTF(id);
        out.flush();
        System.out.println("OK " + id + " " + sock.getSession().getCipherSuite());
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 4) throw new IllegalArgumentException("Server BIND PORT KEYS INBOX");
        Path keys = Path.of(args[2]), inbox = Files.createDirectories(Path.of(args[3]));
        char[] pass = Keys.password();
        SSLContext ctx;
        try { ctx = Keys.server(keys,pass); }
        finally { Arrays.fill(pass,'\0'); }
        try (SSLServerSocket server = (SSLServerSocket)ctx.getServerSocketFactory()
                .createServerSocket(Integer.parseInt(args[1]),16,InetAddress.getByName(args[0]))) {
            server.setEnabledProtocols(new String[]{"TLSv1.3"});
            server.setEnabledCipherSuites(Format.SUITES);
            System.out.println("READY " + server.getLocalPort());
            while (true) {
                try (SSLSocket sock = (SSLSocket)server.accept()) {
                    receive(sock,keys,inbox);
                } catch (Exception e) {
                    System.err.println("Отклонено: " + e.getClass().getSimpleName());
                }
            }
        }
    }
}