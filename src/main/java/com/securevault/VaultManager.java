package com.securevault;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.swing.*;
import java.awt.Dimension;
import java.awt.Font;
import java.io.*;
import java.lang.reflect.Type;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

public class VaultManager {

    private static final String PASSWORDS_FILE = "vault_passwords.dat";
    private final String masterPassword;
    private final Gson gson = new Gson();

    // A password entry stores website, username and encrypted password
    static class PasswordEntry {
        String website;
        String username;
        String encryptedPassword;
        String dateAdded;

        PasswordEntry(String website, String username, String encryptedPassword) {
            this.website = website;
            this.username = username;
            this.encryptedPassword = encryptedPassword;
            this.dateAdded = new java.util.Date().toString();
        }
    }

    public VaultManager(String masterPassword) {
        this.masterPassword = masterPassword;
    }

    // ── AES-256 ENCRYPTION ──────────────────────────────────────────────────
    // AES-256 is the same encryption used by banks and governments
    private SecretKey deriveKey(String password) throws Exception {
        byte[] salt = "SecureVaultSalt1".getBytes();
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, 256);
        SecretKey tmp = factory.generateSecret(spec);
        return new SecretKeySpec(tmp.getEncoded(), "AES");
    }

    private String encrypt(String plainText) throws Exception {
        SecretKey key = deriveKey(masterPassword);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(plainText.getBytes());
        // Combine IV + encrypted data so we can decrypt later
        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);
        return Base64.getEncoder().encodeToString(combined);
    }

    private String decrypt(String encryptedText) throws Exception {
        SecretKey key = deriveKey(masterPassword);
        byte[] combined = Base64.getDecoder().decode(encryptedText);
        // Extract IV from first 16 bytes
        byte[] iv = Arrays.copyOfRange(combined, 0, 16);
        byte[] encrypted = Arrays.copyOfRange(combined, 16, combined.length);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
        return new String(cipher.doFinal(encrypted));
    }

    // ── FILE STORAGE ────────────────────────────────────────────────────────
    private List<PasswordEntry> loadEntries() {
        try {
            if (!Files.exists(Paths.get(PASSWORDS_FILE))) return new ArrayList<>();
            String json = Files.readString(Paths.get(PASSWORDS_FILE));
            Type listType = new TypeToken<List<PasswordEntry>>() {}.getType();
            List<PasswordEntry> entries = gson.fromJson(json, listType);
            return entries != null ? entries : new ArrayList<>();
        } catch (IOException e) {
            return new ArrayList<>();
        }
    }

    private void saveEntries(List<PasswordEntry> entries) {
        try {
            Files.writeString(Paths.get(PASSWORDS_FILE), gson.toJson(entries));
        } catch (IOException e) {
            JOptionPane.showMessageDialog(null, "Error saving vault!", "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    // ── PASSWORD STRENGTH CHECKER ───────────────────────────────────────────
    // This checks how strong a password is — a real security concept called entropy
    public static int[] analyzeStrength(String password) {
        int score = 0;
        String feedback = "";

        boolean hasUpper = password.chars().anyMatch(Character::isUpperCase);
        boolean hasLower = password.chars().anyMatch(Character::isLowerCase);
        boolean hasDigit = password.chars().anyMatch(Character::isDigit);
        boolean hasSpecial = password.matches(".*[!@#$%^&*()_+\\-=\\[\\]{};':\"\\\\|,.<>/?].*");
        boolean longEnough = password.length() >= 12;
        boolean veryLong = password.length() >= 16;

        if (hasUpper) score++;
        if (hasLower) score++;
        if (hasDigit) score++;
        if (hasSpecial) score++;
        if (longEnough) score++;
        if (veryLong) score++;

        return new int[]{score, hasUpper?1:0, hasLower?1:0, hasDigit?1:0, hasSpecial?1:0, password.length()};
    }

    private String getStrengthLabel(int score) {
        return switch (score) {
            case 0, 1 -> "💀 Very Weak";
            case 2 -> "🔴 Weak";
            case 3 -> "🟠 Moderate";
            case 4 -> "🟡 Good";
            case 5 -> "🟢 Strong";
            case 6 -> "✅ Very Strong";
            default -> "Unknown";
        };
    }

    // ── MENU ACTIONS ────────────────────────────────────────────────────────
    public void addPassword() {
        JTextField websiteField = new JTextField();
        JTextField usernameField = new JTextField();
        JPasswordField passwordField = new JPasswordField();

        Object[] fields = {
            "Website / App Name:", websiteField,
            "Username / Email:", usernameField,
            "Password:", passwordField
        };

        int result = JOptionPane.showConfirmDialog(
            null, fields,
            "Add New Password",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE
        );

        if (result != JOptionPane.OK_OPTION) return;

        String website = websiteField.getText().trim();
        String username = usernameField.getText().trim();
        String password = new String(passwordField.getPassword()).trim();

        if (website.isEmpty() || username.isEmpty() || password.isEmpty()) {
            JOptionPane.showMessageDialog(null, "All fields are required!", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // Show strength before saving
        int[] analysis = analyzeStrength(password);
        int score = analysis[0];
        String strengthLabel = getStrengthLabel(score);

        int confirm = JOptionPane.showConfirmDialog(null,
            "Password Strength: " + strengthLabel + "\n\n" +
            "✔ Uppercase: " + (analysis[1]==1 ? "Yes" : "No") + "\n" +
            "✔ Lowercase: " + (analysis[2]==1 ? "Yes" : "No") + "\n" +
            "✔ Numbers:   " + (analysis[3]==1 ? "Yes" : "No") + "\n" +
            "✔ Symbols:   " + (analysis[4]==1 ? "Yes" : "No") + "\n" +
            "✔ Length:    " + analysis[5] + " characters\n\n" +
            "Save this password?",
            "Strength Check", JOptionPane.YES_NO_OPTION);

        if (confirm != JOptionPane.YES_OPTION) return;

        try {
            String encrypted = encrypt(password);
            List<PasswordEntry> entries = loadEntries();
            entries.add(new PasswordEntry(website, username, encrypted));
            saveEntries(entries);
            JOptionPane.showMessageDialog(null,
                "✔ Password saved and encrypted with AES-256!",
                "Saved", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null, "Encryption failed: " + e.getMessage(),
                "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    public void viewAll() {
        List<PasswordEntry> entries = loadEntries();
        if (entries.isEmpty()) {
            JOptionPane.showMessageDialog(null, "No passwords saved yet.", "Vault Empty", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%-5s %-20s %-25s %-20s%n", "#", "WEBSITE", "USERNAME", "ADDED"));
        sb.append("─".repeat(75)).append("\n");

        for (int i = 0; i < entries.size(); i++) {
            PasswordEntry e = entries.get(i);
            try {
                String decrypted = decrypt(e.encryptedPassword);
                sb.append(String.format("%-5d %-20s %-25s %-20s%n",
                    i + 1, e.website, e.username, e.dateAdded.substring(0, 10)));
                sb.append(String.format("      Password: %s%n%n", decrypted));
            } catch (Exception ex) {
                sb.append(i + 1).append(". ").append(e.website).append(" - [Decryption Error]\n");
            }
        }

        JTextArea textArea = new JTextArea(sb.toString());
        textArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        textArea.setEditable(false);
        JScrollPane scrollPane = new JScrollPane(textArea);
        scrollPane.setPreferredSize(new Dimension(650, 400));

        JOptionPane.showMessageDialog(null, scrollPane, "All Saved Passwords", JOptionPane.PLAIN_MESSAGE);
    }

    public void search() {
        String keyword = JOptionPane.showInputDialog(null,
            "Enter website or username to search:",
            "Search", JOptionPane.PLAIN_MESSAGE);

        if (keyword == null || keyword.trim().isEmpty()) return;

        List<PasswordEntry> entries = loadEntries();
        StringBuilder sb = new StringBuilder();

        for (PasswordEntry e : entries) {
            if (e.website.toLowerCase().contains(keyword.toLowerCase()) ||
                e.username.toLowerCase().contains(keyword.toLowerCase())) {
                try {
                    String decrypted = decrypt(e.encryptedPassword);
                    sb.append("🌐 Website:  ").append(e.website).append("\n");
                    sb.append("👤 Username: ").append(e.username).append("\n");
                    sb.append("🔑 Password: ").append(decrypted).append("\n");
                    sb.append("📅 Added:    ").append(e.dateAdded.substring(0, 10)).append("\n");
                    sb.append("─".repeat(40)).append("\n");
                } catch (Exception ex) {
                    sb.append(e.website).append(" - [Decryption Error]\n");
                }
            }
        }

        if (sb.isEmpty()) {
            JOptionPane.showMessageDialog(null, "No results found for: " + keyword,
                "Search", JOptionPane.INFORMATION_MESSAGE);
        } else {
            JTextArea textArea = new JTextArea(sb.toString());
            textArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
            textArea.setEditable(false);
            JScrollPane scrollPane = new JScrollPane(textArea);
            scrollPane.setPreferredSize(new Dimension(500, 350));
            JOptionPane.showMessageDialog(null, scrollPane, "Search Results", JOptionPane.PLAIN_MESSAGE);
        }
    }

    public void delete() {
        List<PasswordEntry> entries = loadEntries();
        if (entries.isEmpty()) {
            JOptionPane.showMessageDialog(null, "No passwords to delete.", "Empty", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String[] options = entries.stream()
            .map(e -> e.website + " (" + e.username + ")")
            .toArray(String[]::new);

        String selected = (String) JOptionPane.showInputDialog(null,
            "Select password to delete:",
            "Delete Password",
            JOptionPane.PLAIN_MESSAGE,
            null, options, options[0]);

        if (selected == null) return;

        int confirm = JOptionPane.showConfirmDialog(null,
            "Are you sure you want to delete:\n" + selected,
            "Confirm Delete", JOptionPane.YES_NO_OPTION);

        if (confirm != JOptionPane.YES_OPTION) return;

        int index = Arrays.asList(options).indexOf(selected);
        entries.remove(index);
        saveEntries(entries);
        JOptionPane.showMessageDialog(null, "✔ Password deleted.", "Deleted", JOptionPane.INFORMATION_MESSAGE);
    }

    public void checkStrength() {
        String password = JOptionPane.showInputDialog(null,
            "Enter a password to check its strength:",
            "Password Strength Checker", JOptionPane.PLAIN_MESSAGE);

        if (password == null || password.isEmpty()) return;

        int[] analysis = analyzeStrength(password);
        int score = analysis[0];
        String label = getStrengthLabel(score);

        String bar = "█".repeat(score) + "░".repeat(6 - score);

        JOptionPane.showMessageDialog(null,
            "🔐 Password Strength Analysis\n" +
            "─────────────────────────────\n" +
            "Strength:  " + label + "\n" +
            "Score:     [" + bar + "] " + score + "/6\n\n" +
            "✔ Uppercase letters: " + (analysis[1]==1 ? "✅ Yes" : "❌ No") + "\n" +
            "✔ Lowercase letters: " + (analysis[2]==1 ? "✅ Yes" : "❌ No") + "\n" +
            "✔ Numbers:           " + (analysis[3]==1 ? "✅ Yes" : "❌ No") + "\n" +
            "✔ Special symbols:   " + (analysis[4]==1 ? "✅ Yes" : "❌ No") + "\n" +
            "✔ Length:            " + analysis[5] + " characters\n\n" +
            "💡 Tip: Use 12+ characters with symbols for strong passwords!",
            "Strength Result", JOptionPane.INFORMATION_MESSAGE);
    }

    // ── BREACH CHECKER ──────────────────────────────────────────────────────
    // Uses HaveIBeenPwned API with k-anonymity — password never leaves your PC!
    public void checkBreach() {
        String password = JOptionPane.showInputDialog(null,
            "Enter a password to check if it appeared in a data breach:",
            "Breach Checker", JOptionPane.PLAIN_MESSAGE);

        if (password == null || password.isEmpty()) return;

        JOptionPane.showMessageDialog(null,
            "🔍 Checking breach databases...\n(Using k-anonymity — your password stays private)",
            "Checking...", JOptionPane.INFORMATION_MESSAGE);

        try {
            // Step 1: SHA-1 hash the password
            MessageDigest digest = MessageDigest.getInstance("SHA-1");
            byte[] hashBytes = digest.digest(password.getBytes());
            StringBuilder hexHash = new StringBuilder();
            for (byte b : hashBytes) {
                hexHash.append(String.format("%02X", b));
            }
            String fullHash = hexHash.toString().toUpperCase();

            // Step 2: Send only first 5 characters to API (k-anonymity!)
            String prefix = fullHash.substring(0, 5);
            String suffix = fullHash.substring(5);

            // Step 3: Call HaveIBeenPwned API
            HttpClient client = HttpClient.newHttpClient();
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("https://api.pwnedpasswords.com/range/" + prefix))
                .header("Add-Padding", "true")
                .build();

            HttpResponse<String> response = client.send(request,
                HttpResponse.BodyHandlers.ofString());

            // Step 4: Check if our hash suffix appears in the results
            String[] lines = response.body().split("\n");
            int count = 0;
            for (String line : lines) {
                String[] parts = line.split(":");
                if (parts[0].trim().equalsIgnoreCase(suffix)) {
                    count = Integer.parseInt(parts[1].trim());
                    break;
                }
            }

            // Step 5: Show result
            if (count > 0) {
                JOptionPane.showMessageDialog(null,
                    "⚠️ BREACH DETECTED!\n\n" +
                    "This password has appeared in " + count + " data breach(es).\n\n" +
                    "❌ Do NOT use this password!\n" +
                    "✔ Change it immediately on all accounts.",
                    "Breach Found!", JOptionPane.ERROR_MESSAGE);
            } else {
                JOptionPane.showMessageDialog(null,
                    "✅ SAFE!\n\n" +
                    "This password was NOT found in any known data breaches.\n\n" +
                    "💡 Still make sure it's strong and unique!",
                    "No Breach Found", JOptionPane.INFORMATION_MESSAGE);
            }

        } catch (Exception e) {
            JOptionPane.showMessageDialog(null,
                "Could not connect to breach database.\nCheck your internet connection.\n\nError: " + e.getMessage(),
                "Connection Error", JOptionPane.ERROR_MESSAGE);
        }
    }
}

