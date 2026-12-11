package sft;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import javax.net.ssl.*;

final class Transfer {
    static String send(String host, int port, Path dir, char[] pass, Path file,
                       String suite, String signer) throws Exception {
        String name = file.getFileName().toString();
        long size = Files.size(file);
        Format.validate(name, size);
        String alias = Format.alias(signer);
        Signature signature = Format.signature(signer);
        PrivateKey key = (PrivateKey)Keys.store(dir.resolve(alias+".p12"),pass)
                .getKey(alias,pass);
        signature.initSign(key);
        SSLContext ctx = Keys.client(dir);
        try (Socket tcp = new Socket()) {
            tcp.connect(new InetSocketAddress(host,port),Format.TIMEOUT);
            try (SSLSocket s = (SSLSocket)ctx.getSocketFactory()
                    .createSocket(tcp,host,port,true)) {
                SSLParameters p = s.getSSLParameters();
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setCipherSuites(new String[]{suite});
                p.setEndpointIdentificationAlgorithm("HTTPS");
                s.setSSLParameters(p);
                s.setSoTimeout(Format.TIMEOUT);
                s.startHandshake();
                DataInputStream in = new DataInputStream(s.getInputStream());
                DataOutputStream out = new DataOutputStream(s.getOutputStream());
                byte[] nonce = new byte[32];
                in.readFully(nonce);
                out.writeInt(Format.MAGIC);
                out.writeUTF(signer);
                out.writeUTF(name);
                out.writeLong(size);
                byte[] digest;
                try (InputStream src = Files.newInputStream(file)) {
                    digest = Format.copy(src,out,size);
                    if (src.read() != -1) throw new IOException("Файл вырос при чтении");
                }
                signature.update(Format.manifest(nonce,s.getSession().getCipherSuite(),
                        signer,name,size,digest));
                byte[] sign = signature.sign();
                out.writeInt(sign.length);
                out.write(sign);
                out.flush();
                if (!in.readBoolean()) throw new IOException("Сервер отклонил передачу");
                return in.readUTF();
            }
        }
    }
}