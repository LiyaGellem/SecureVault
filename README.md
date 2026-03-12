# 🔐 SecureVault — Java Password Manager

A cybersecurity-focused password manager built in Java, demonstrating real-world security concepts including AES-256 encryption, SHA-256 hashing with salt, and k-anonymity breach detection.

> Built by Liyabona Meyeliseli — Final Year Diploma Student, Tshwane University of Technology

---

## 🛡️ Security Features

| Feature | Technology Used |
|---|---|
| Master password protection | SHA-256 hashing with random salt |
| Password storage | AES-256 CBC encryption |
| Breach detection | HaveIBeenPwned API with k-anonymity |
| Password strength analysis | Entropy-based scoring |
| Secure key derivation | PBKDF2WithHmacSHA256 (65,536 iterations) |

---

## 🚀 Features

- ➕ **Add passwords** — encrypted with AES-256 before saving to disk
- 👁 **View all passwords** — decrypted on the fly using master password
- 🔍 **Search** — find passwords by website or username
- 🗑 **Delete** — remove saved entries securely
- 💪 **Password strength checker** — scores based on length, symbols, numbers
- 🛡 **Breach checker** — checks HaveIBeenPwned database using k-anonymity so your password never leaves your computer

---

## 🔑 How The Security Works

### AES-256 Encryption
Every password is encrypted using AES-256 in CBC mode before being saved to disk. The encryption key is derived from your master password using PBKDF2 with 65,536 iterations — making brute force attacks computationally expensive.

### SHA-256 Hashing with Salt
Your master password is never stored in plain text. It is hashed using SHA-256 combined with a randomly generated salt, preventing rainbow table attacks.

### K-Anonymity Breach Detection
When checking for breaches, your password is hashed with SHA-1 and only the first 5 characters of the hash are sent to the HaveIBeenPwned API. The full password never leaves your computer — this is called k-anonymity.

---

## 🖥️ How To Run

### Requirements
- Java 17 or higher — download at https://adoptium.net

### Run the app
```bash
java -jar SecureVault.jar
```

### Build from source
```bash
git clone https://github.com/LiyaGellem/SecureVault.git
cd SecureVault/securevault
mvn package -DskipTests
java -jar target/securevault-1.0-SNAPSHOT.jar
```

---

## 🗂️ Project Structure
```
securevault/
├── src/main/java/com/securevault/
│   ├── Main.java          # Entry point and GUI menu
│   ├── AuthManager.java   # Master password hashing and vault locking
│   └── VaultManager.java  # AES-256 encryption, storage, breach checking
└── pom.xml                # Maven dependencies
```

---

## 🧰 Technologies Used

- **Java 22**
- **javax.crypto** — AES-256 encryption
- **java.security** — SHA-256 hashing, PBKDF2 key derivation
- **javax.swing** — GUI (JOptionPane)
- **Gson** — JSON password storage
- **HaveIBeenPwned API** — breach detection
- **Maven** — dependency management

---

## 👨‍💻 Author

**Liyabona Meyeliseli**
Final Year Diploma in ICT — Tshwane University of Technology (TUT)
GitHub: https://github.com/LiyaGellem

---

## 📜 License
MIT License — free to use and learn from.
