package com.securevault;

import javax.swing.JOptionPane;
import javax.swing.UIManager;

public class Main {

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception e) {
            // fallback to default
        }

        showSplash();

        AuthManager am = new AuthManager();

        if (!am.vaultExists()) {
            String masterPassword = JOptionPane.showInputDialog(null,
                "Welcome to SecureVault!\nCreate a master password:",
                "Setup - SecureVault",
                JOptionPane.PLAIN_MESSAGE
            );

            if (masterPassword == null || masterPassword.trim().isEmpty()) {
                JOptionPane.showMessageDialog(null,
                    "No password entered. Exiting.",
                    "Cancelled",
                    JOptionPane.WARNING_MESSAGE);
                return;
            }

            am.createVault(masterPassword);
            JOptionPane.showMessageDialog(null,
                "✔ Vault created successfully!\nRemember your master password — it cannot be recovered.",
                "Vault Created",
                JOptionPane.INFORMATION_MESSAGE);
        }

        // Login
        String masterPassword = JOptionPane.showInputDialog(null,
            "Enter your master password:",
            "Login - SecureVault",
            JOptionPane.PLAIN_MESSAGE
        );

        if (masterPassword == null) {
            return;
        }

        if (!am.unlock(masterPassword)) {
            JOptionPane.showMessageDialog(null,
                "✘ Wrong password! Access denied.",
                "Access Denied",
                JOptionPane.ERROR_MESSAGE);
            return;
        }

        JOptionPane.showMessageDialog(null,
            "✔ Vault unlocked! Welcome back.",
            "Access Granted",
            JOptionPane.INFORMATION_MESSAGE);

        VaultManager vault = new VaultManager(masterPassword);
        showMenu(vault);
    }

    public static void showSplash() {
        JOptionPane.showMessageDialog(
            null,
            "╔══════════════════════════════════╗\n" +
            "║      🔐 SECURE VAULT v1.0        ║\n" +
            "║   Your Personal Password Manager ║\n" +
            "║   Built with Java & AES-256      ║\n" +
            "╚══════════════════════════════════╝",
            "SecureVault",
            JOptionPane.PLAIN_MESSAGE
        );
    }

    public static void showMenu(VaultManager vault) {
        String[] options = {
            "➕ Add Password",
            "👁 View All",
            "🔍 Search",
            "🗑 Delete",
            "💪 Check Strength",
            "🛡 Check Breach",
            "🚪 Exit"
        };

        while (true) {
            int choice = JOptionPane.showOptionDialog(
                null,
                "What would you like to do?",
                "SecureVault - Main Menu",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE,
                null,
                options,
                options[0]
            );

            switch (choice) {
                case 0 -> vault.addPassword();
                case 1 -> vault.viewAll();
                case 2 -> vault.search();
                case 3 -> vault.delete();
                case 4 -> vault.checkStrength();
                case 5 -> vault.checkBreach();
                case 6, -1 -> {
                    JOptionPane.showMessageDialog(null,
                        "Goodbye! Stay secure. 🔐",
                        "SecureVault",
                        JOptionPane.PLAIN_MESSAGE);
                    return;
                
                }
            }
        }
    }
}
