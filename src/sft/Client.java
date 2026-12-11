package sft;

import java.awt.*;
import java.nio.file.*;
import java.util.Arrays;
import javax.swing.*;

public class Client {
    private JFrame window;
    private final JTextField host = new JTextField("localhost");
    private final JSpinner port = new JSpinner(new SpinnerNumberModel(8443,1,65535,1));
    private final JTextField keys = new JTextField("client-keys");
    private final JPasswordField password = new JPasswordField();
    private final JTextField file = new JTextField();
    private final JComboBox<String> cipher = new JComboBox<>(
            new String[]{"AES-128-GCM","ChaCha20-Poly1305"});
    private final JComboBox<String> signer = new JComboBox<>(Format.SIGNERS);
    private final JLabel status = new JLabel("Выберите файл для передачи");
    private final JButton send = new JButton("Передать");

    JPanel panel() {
        JPanel grid = new JPanel(new GridLayout(0,2,8,7));
        JButton browse = new JButton("Выбрать файл…");
        browse.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showOpenDialog(window) == JFileChooser.APPROVE_OPTION)
                file.setText(chooser.getSelectedFile().getAbsolutePath());
        });
        row(grid,"Адрес сервера",host);
        row(grid,"Порт",port);
        row(grid,"Каталог ключей клиента",keys);
        row(grid,"Пароль хранилища",password);
        grid.add(browse); grid.add(file);
        row(grid,"Шифрование",cipher);
        row(grid,"Подпись файла",signer);
        JPanel panel = new JPanel(new BorderLayout(8,12));
        panel.setBorder(BorderFactory.createEmptyBorder(15,15,15,15));
        panel.add(grid,BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout(8,5));
        bottom.add(status,BorderLayout.CENTER); bottom.add(send,BorderLayout.EAST);
        panel.add(bottom,BorderLayout.SOUTH);
        send.addActionListener(e -> start());
        return panel;
    }

    private void show() {
        window = new JFrame("Защищённая передача файлов");
        window.setContentPane(panel());
        window.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        window.setMinimumSize(new Dimension(620,340));
        window.pack(); window.setLocationByPlatform(true); window.setVisible(true);
    }

    private static void row(JPanel panel, String label, JComponent input) {
        panel.add(new JLabel(label)); panel.add(input);
    }

    private void start() {
        String address = host.getText().trim(), path = file.getText();
        String keyDir = keys.getText();
        int number = (Integer)port.getValue();
        String suite = Format.SUITES[cipher.getSelectedIndex()];
        String algorithm = (String)signer.getSelectedItem();
        char[] pass = password.getPassword();
        send.setEnabled(false); status.setText("Идёт передача…");
        new SwingWorker<String,Void>() {
            protected String doInBackground() throws Exception {
                try {
                    return Transfer.send(address,number,Path.of(keyDir),pass,
                            Path.of(path),suite,algorithm);
                } finally { Arrays.fill(pass,'\0'); }
            }
            protected void done() {
                try { status.setText("Принято: " + get()); }
                catch (Exception e) {
                    status.setText("Передача не подтверждена");
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    JOptionPane.showMessageDialog(window,cause.toString(),
                            "Ошибка",JOptionPane.ERROR_MESSAGE);
                } finally { send.setEnabled(true); }
            }
        }.execute();
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) { SwingUtilities.invokeLater(() -> new Client().show()); return; }
        if (args.length != 6) throw new IllegalArgumentException(
                "Client HOST PORT KEYS FILE aes|chacha Ed25519|RSA-PSS");
        String suite = switch (args[4]) {
            case "aes" -> Format.SUITES[0];
            case "chacha" -> Format.SUITES[1];
            default -> throw new IllegalArgumentException("Шифр: aes или chacha");
        };
        char[] pass = Keys.password();
        try {
            System.out.println("OK " + Transfer.send(args[0],Integer.parseInt(args[1]),
                    Path.of(args[2]),pass,Path.of(args[3]),suite,args[5]));
        } finally { Arrays.fill(pass,'\0'); }
    }
}