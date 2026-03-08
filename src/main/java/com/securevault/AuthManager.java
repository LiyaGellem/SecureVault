package com.securevault;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

public class AuthManager {
    // This is where we save the vault lock file on the user's computer
    private static final String VAULT_FILE = "vault_auth.dat";

    public AuthManager()
    {
        
    }
    // We use SHA-256 to hash the master password — never store passwords as plain text!
    // This is a real cybersecurity principle called "hashing"
    private String hashPassword(String password, String salt)
    {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            // We combine password + salt before hashing
            // Salt prevents "rainbow table" attacks — another real security concept
            String saltedPassword = password + salt;
            byte[] hashBytes = digest.digest(saltedPassword.getBytes());
            return Base64.getEncoder().encodeToString(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Hashing failed", e);
        }
    }

    // Generate a random salt — different every time vault is created
    private String generateSalt() {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public boolean vaultExists() {
        return Files.exists(Paths.get(VAULT_FILE));
    
    
    }

    public void createVault(String masterPassword) {
        try {
            String salt = generateSalt();
            String hashedPassword = hashPassword(masterPassword, salt);

            // Save salt and hash separated by a colon
            String data = salt + ":" + hashedPassword;
            Files.writeString(Paths.get(VAULT_FILE), data);
        } catch (IOException e) {
            throw new RuntimeException("Could not create vault", e);
        }
    }

    public boolean unlock(String masterPassword) {
        try {
            String data = Files.readString(Paths.get(VAULT_FILE));
            String[] parts = data.split(":");
            String savedSalt = parts[0];
            String savedHash = parts[1];

            // Hash the entered password with the same salt and compare
            String enteredHash = hashPassword(masterPassword, savedSalt);
            return enteredHash.equals(savedHash);
        } catch (IOException e) {
            return false;
        }
    }
}
