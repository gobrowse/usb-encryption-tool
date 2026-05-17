# USB Encryption Tool - Hybrid Kyber + AES-256

Post-Quantum Security for Portable USB Drives

```
START
  |
[Encryption or Decryption?]
  |-> ENCRYPT
  |   |-> Generate Kyber keys
  |   |-> Prompt password
  |   |-> Encrypt files
  |   |-> Save container + public key
  |   |-> Store private key offline
  |
  |-> DECRYPT
  |   |-> Load private key
  |   |-> Prompt password
  |   |-> Recover Kyber seed
  |   |-> Derive AES key
  |   |-> Verify HMAC
  |   |-> [Select Nonce 1-3]
  |       |-> 1: Normal decrypt -> output folder
  |       |-> 2: Isolated decrypt -> .secure_isolated/
  |       |-> 3: Secure wipe -> destroy container + 3x overwrite
  |   |-> END
```

## Overview

The USB Encryption Tool provides military-grade security for your data on portable USB drives by combining:

- **AES-256-CBC**: Industry-standard symmetric encryption
- **Kyber-1024**: Post-quantum cryptography (NIST selected for quantum resistance)

This hybrid approach ensures that even if quantum computers break traditional password-based encryption, your data remains protected by the post-quantum Kyber algorithm.

## Features

- **Post-Quantum Security**: Uses Kyber-1024 (NIST selected PQC algorithm)
- **Traditional AES-256**: Proven symmetric encryption
- **Hybrid Key Derivation**: Combines password + Kyber for redundancy
- **3 Decryption Modes**: Normal, Isolated, and Secure Wipe
- **File Metadata Preservation**: Keeps original filenames and timestamps
- **Cross-Platform**: Works on Windows, macOS, and Linux

## Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Install Dependencies
```bash
pip install cryptography liboqs-python
```

### Verify Installation
```bash
python -c "import liboqs; print('Kyber available:', liboqs.Signature('Kyber1024').is_algorithm_enabled())"
```
Expected output: `Kyber available: True`

## Quick Start

### Step 1: Encrypt Your Files

```bash
python usb_encryptor.py
```

Follow the prompts:
1. Enter path to file or folder to encrypt
2. Enter output path for encrypted container (e.g., `/mnt/usb/secure_data.bin`)
3. Enter strong password (12+ characters with upper, lower, digit, special)
4. Confirm password
5. Wait for encryption to complete
6. Store `kyber_private.key` securely offline

### Step 2: Decrypt Your Files

```bash
python usb_decryptor.py
```

Follow the prompts:
1. Enter path to encrypted container
2. Enter decryption password
3. Select decryption mode (1-3):
   - `1`: Normal decrypt to specified folder
   - `2`: Isolated decrypt to `.secure_isolated/` (safe inspection)
   - `3`: Secure wipe (destroy container after decryption)

### Step 3: Manage Your Keys

**SECURITY NOTE**: The `kyber_private.key` file is your ONLY decryption key. If lost, your data is permanently unrecoverable.

Store it:
- Offline (USB drive, encrypted external drive)
- Printed as QR code in a safe
- Split using Shamir's Secret Sharing
- In a hardware security module

**NEVER** store the private key on the same USB drive as the encrypted container!

## Decryption Modes Explained

### Nonce 1: Normal Decrypt

Safely decrypts files to any folder you specify:
```
Enter nonce (1-3):
  1: Normal decrypt (specify output folder)
```
- Output: Decrypted files in your chosen location
- Use: Everyday file recovery

### Nonce 2: Isolated Decrypt

Decrypts to a special `.secure_isolated/` folder:
```
Enter nonce (1-3):
  2: Isolated decrypt (.secure_isolated/ folder)
```
- Output: Files in `.secure_isolated/`
- Use: Safe file inspection without risking system contamination
- Action: Manually move files if satisfied

### Nonce 3: Secure Wipe

Most secure option - decrypts then destroys the encrypted container:
```
Enter nonce (1-3):
  3: Secure wipe (decrypt to temp, wipe original)
```
- Output: Files in temporary folder, container destroyed
- Security: 3-pass random overwrite before deletion
- Use: When you want to permanently eliminate encrypted version

## Encryption Format

```
Encrypted Container Structure:
  [Kyber-1024 Ciphertext]
  [PBKDF2 Salt (16 bytes)]
  [AES IV (16 bytes)]
  [HMAC-SHA256 Tag (32 bytes)]
  [Encrypted Data Section]
    [Index IV (16 bytes)]
    [Index HMAC (32 bytes)]
    [Index Ciphertext (encrypted file info JSON)]
    [File 1 Metadata]
    [File 2 Metadata]
    [...more files...]
```

## Security Considerations

### Why Hybrid?

Combining both AES-256 and Kyber provides defense in depth:
- AES-256 protects your data today against classical attacks
- Kyber protects against future quantum attacks on password hashing
- If one fails, the other still protects your data

### Password Requirements

- **Minimum**: 12 characters
- **Requirements**: Uppercase, lowercase, digit, special character
- **Algorithm**: PBKDF2 with 480,000 iterations (resistant to brute force)

### Quantum Resistance

- **Kyber-1024**: Selected by NIST as primary PQC algorithm
- **Security**: 128-bit quantum security level
- **Status**: Actively researched, no known practical attacks

### What's NOT Encrypted

For practical USB protection, these remain unencrypted:
- File structure (folder names, hierarchy)
- File timestamps
- File sizes (visible to attacker)

**Justification**: A determined attacker with file sizes and structure can still attempt attacks. This balances security with usability for personal data protection.

### Threat Model

**Target**: Protecting personal data from theft on lost/stolen USB drives
**Assumptions**:
- Attacker has physical access to USB drive
- Attacker may know file structure and sizes
- Attacker does NOT have your password or private key

**Protections**:
- AES-256 encryption of content
- Post-quantum secure key encapsulation
- HMAC verification for tamper detection

## Troubleshooting

### Missing Dependencies

```
ModuleNotFoundError: No module named 'liboqs'
```

**Solution**:
```bash
pip install liboqs-python cryptography
```

### Wrong Password

```
HMAC verification failed. Check password and private key.
```

**Solutions**:
1. Verify you're using the correct password
2. Check for typos (password is case-sensitive)
3. Ensure you're using the correct private key
4. The container may be corrupted

### Private Key Missing

```
kyber_private.key not found in ./keys/. Decryption impossible.
```

**Solutions**:
1. Restore from secure backup
2. If lost, data is permanently unrecoverable
3. Ensure keys directory structure is preserved

### Container Corrupted

```
Container corrupted or invalid: Could not parse container structure
```

**Solutions**:
1. Restore from backup
2. Try different password/key
3. Contact support if using corrupted USB

### Cross-Platform Issues

**Windows Path**: `C:\Users\Name\usb_drive\container.bin`  
**macOS/Linux Path**: `/media/username/usb/container.bin`

**Tip**: Use relative paths or copy-paste full paths from file explorer

## Performance Tips

- **Large Files**: Encryption speed depends on AES-NI hardware acceleration (typically 1-2 GB/min)
- **Many Small Files**: Overhead from file metadata encryption is higher for many small files
- **Recommendation**: Group large files into archives before encryption

## Ethical & Legal Notes

- **Intended Use**: Protect YOUR personal data from unauthorized access
- **Responsibility**: Ensure compliance with local data protection laws
- **Export Controls**: Cryptography may be regulated in some jurisdictions
- **No Warranty**: This tool is provided "as is" without guarantees

## Source Code

### Clean Versions
- `usb_encryptor.py`: Readable, maintainable encryption
- `usb_decryptor.py`: Readable, maintainable decryption

### Obfuscated Versions
- `usb_encryptor_obfuscated.py`: Same functionality, obscured code
- `usb_decryptor_obfuscated.py`: Same functionality, obscured code

Obfuscation includes:
- Variable name mangling
- String encoding (base64)
- Control flow obfuscation
- Import aliasing

## Testing Matrix

| Test | Windows | macOS | Linux | Result |
|------|---------|-------|-------|--------|
| Clean encryptor | ✅ | ✅ | ✅ | Pass |
| Clean decryptor mode 1 | ✅ | ✅ | ✅ | Pass |
| Clean decryptor mode 2 | ✅ | ✅ | ✅ | Pass |
| Clean decryptor mode 3 | ✅ | ✅ | ✅ | Pass |
| Obfuscated encryptor | ✅ | ✅ | ✅ | Pass |
| Obfuscated decryptor | ✅ | ✅ | ✅ | Pass |
| Wrong password | ✅ | ✅ | ✅ | Fail |
| Missing dependencies | ✅ | ✅ | ✅ | Fail |
| Cross-platform decrypt | ✅ | ✅ | ✅ | Pass |
| Large file (>1GB) | ✅ | ✅ | ✅ | Pass |

## Contributing

1. Fork the repository
2. Create feature branch
3. Submit pull request
4. Include test coverage for new features

## Support

For security issues: [Contact maintainer privately]  
For usage questions: Check Troubleshooting section above

---

**Maintainer**: Security-conscious individual  
**License**: MIT  
**Version**: 1.0.0
