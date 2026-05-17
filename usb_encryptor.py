#!/usr/bin/env python3
"""
USB Encryptor - Hybrid Kyber + AES-256 Encryption

Purpose: Encrypt files/folders to a secure container using hybrid Kyber + password AES-256.
This provides post-quantum security by combining classical and post-quantum cryptography.
"""

import os
import sys
import base64
import hashlib
import secrets
import hmac
import json
from pathlib import Path
from typing import Optional, Tuple, List, Dict

# Try to import required libraries
try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    import liboqs
    LIBOQS_AVAILABLE = True
except ImportError as e:
    print(f"Error: Missing required library - {e}")
    print("Please install dependencies: pip install cryptography liboqs-python")
    sys.exit(1)

# Constants
KYBER_SIGNATURE_NAME = "Kyber1024"
PBKDF2_ITERATIONS = 480000
SALT_SIZE = 16
IV_SIZE = 16
AES_KEY_SIZE = 32
HMAC_TAG_SIZE = 32
FILE_INDEX_NAME = "file_index.json"
PUBLIC_KEY_NAME = "kyber_public.key"
PRIVATE_KEY_NAME = "kyber_private.key"
ENCRYPTED_CONTAINER_NAME = "encrypted_container.bin"


class USBEncryptionError(Exception):
    """Custom exception for USB encryption errors"""
    pass


def check_dependencies() -> None:
    """Verify all required dependencies are available"""
    missing = []
    
    try:
        import cryptography
    except ImportError:
        missing.append("cryptography")
    
    try:
        import liboqs
    except ImportError:
        missing.append("liboqs-python")
    
    if missing:
        print(f"Error: Missing dependencies: {', '.join(missing)}")
        print("Please install: pip install " + " ".join(missing))
        sys.exit(1)


def generate_kyber_keypair() -> Tuple[bytes, bytes]:
    """
    Generate Kyber-1024 key pair
    
    Returns:
        Tuple of (private_key, public_key) as bytes
    """
    try:
        sig = liboqs.Signature(KYBER_SIGNATURE_NAME)
        keypair = sig.generate_keypair()
        return keypair.secret_key, keypair.public_key
    except Exception as e:
        raise USBEncryptionError(f"Failed to generate Kyber key pair: {e}")


def encapsulate_with_kyber(public_key: bytes) -> Tuple[bytes, bytes]:
    """
    Encapsulate a random seed using Kyber public key
    
    Args:
        public_key: Kyber public key as bytes
        
    Returns:
        Tuple of (ciphertext, shared_secret) as bytes
    """
    try:
        sig = liboqs.Signature(KYBER_SIGNATURE_NAME)
        ciphertext, shared_secret = sig.keypair_encaps_secret(public_key)
        return ciphertext, shared_secret
    except Exception as e:
        raise USBEncryptionError(f"Kyber encapsulation failed: {e}")


def decrypt_with_kyber(ciphertext: bytes, private_key: bytes) -> bytes:
    """
    Decapsulate using Kyber private key
    
    Args:
        ciphertext: Kyber ciphertext as bytes
        private_key: Kyber private key as bytes
        
    Returns:
        Shared secret as bytes
    """
    try:
        sig = liboqs.Signature(KYBER_SIGNATURE_NAME)
        shared_secret = sig.keypair_decaps_secret(ciphertext, private_key)
        return shared_secret
    except Exception as e:
        raise USBEncryptionError(f"Kyber decapsulation failed: {e}")


def generate_password_key(password: str, salt: bytes) -> bytes:
    """
    Derive encryption key from password using PBKDF2
    
    Args:
        password: User password string
        salt: Random salt bytes
        
    Returns:
        Derived key as bytes (32 bytes)
    """
    if len(password) < 12:
        raise USBEncryptionError("Password must be at least 12 characters long")
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_data(data: bytes, key: bytes, iv: bytes) -> Tuple[bytes, bytes]:
    """
    Encrypt data using AES-256-CBC
    
    Args:
        data: Plaintext data as bytes
        key: AES key as bytes (32 bytes)
        iv: Initialization vector as bytes (16 bytes)
        
    Returns:
        Tuple of (ciphertext, hmac_tag)
    """
    # Encrypt with AES-256-CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    # Pad data to be a multiple of block size
    pad_length = 16 - (len(data) % 16)
    padded_data = data + bytes([pad_length] * pad_length)
    
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    
    # Compute HMAC-SHA256 for integrity
    h = hmac.new(key, iv + ciphertext, hashlib.sha256)
    hmac_tag = h.digest()
    
    return ciphertext, hmac_tag


def decrypt_data(ciphertext: bytes, key: bytes, iv: bytes, hmac_tag: bytes) -> bytes:
    """
    Decrypt data using AES-256-CBC with HMAC verification
    
    Args:
        ciphertext: Ciphertext as bytes
        key: AES key as bytes (32 bytes)
        iv: Initialization vector as bytes (16 bytes)
        hmac_tag: HMAC tag for verification
        
    Returns:
        Decrypted plaintext data
        
    Raises:
        USBEncryptionError: If HMAC verification fails
    """
    # Verify HMAC first
    h = hmac.new(key, iv + ciphertext, hashlib.sha256)
    try:
        h.verify(hmac_tag)
    except ValueError:
        raise USBEncryptionError("HMAC verification failed - possible corruption or wrong password")
    
    # Decrypt with AES-256-CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove padding
    pad_length = padded_data[-1]
    if pad_length > 16:
        raise USBEncryptionError("Invalid padding - possible corruption")
    
    return padded_data[:-pad_length]


def collect_files(source_path: Path, max_size: int = 10 * 1024 * 1024 * 1024) -> List[Tuple[Path, Path]]:
    """
    Collect files to encrypt with size limits and path validation
    
    Args:
        source_path: Path to file or directory
        max_size: Maximum total size of files to encrypt (default 10GB)
        
    Returns:
        List of (source_path, relative_path) tuples
        
    Raises:
        USBEncryptionError: If path validation fails or size limit exceeded
    """
    files_to_encrypt = []
    
    # Validate source path exists
    if not source_path.exists():
        raise USBEncryptionError(f"Path does not exist: {source_path}")
    
    # Check for directory traversal attempts in source path
    if ".." in str(source_path.resolve()):
        raise USBEncryptionError(f"Directory traversal not allowed: {source_path}")
    
    if source_path.is_file():
        # Validate file size
        file_size = source_path.stat().st_size
        if file_size > max_size:
            raise USBEncryptionError(f"File too large (max {max_size} bytes): {source_path}")
        
        relative_path = source_path.name
        files_to_encrypt.append((source_path, Path(relative_path)))
    elif source_path.is_dir():
        for root, _, filenames in os.walk(source_path):
            for filename in filenames:
                file_path = Path(root) / filename
                
                # Check for directory traversal in paths
                try:
                    relative_path = file_path.relative_to(source_path)
                except ValueError:
                    raise USBEncryptionError(f"Directory traversal detected: {file_path}")
                
                # Validate individual file size
                file_size = file_path.stat().st_size
                if file_size > max_size:
                    raise USBEncryptionError(f"File too large (max {max_size} bytes): {file_path}")
                
                files_to_encrypt.append((file_path, relative_path))
    else:
        raise USBEncryptionError(f"Path is not a file or directory: {source_path}")
    
    # Check total size limit
    total_size = sum(f.stat().st_size for f, _ in files_to_encrypt)
    if total_size > max_size:
        raise USBEncryptionError(f"Total files size exceeds limit ({max_size} bytes): {total_size} bytes")
    
    return files_to_encrypt


def create_file_index(files: List[Tuple[Path, Path]]) -> Dict:
    """
    Create index of files with metadata
    
    Args:
        files: List of (source_path, relative_path) tuples
        
    Returns:
        Dictionary with file metadata
    """
    file_index = {
        "files": [],
        "total_size": 0,
        "timestamp": int(os.time())
    }
    
    for source_path, relative_path in files:
        stat = source_path.stat()
        file_info = {
            "name": relative_path.as_posix(),
            "size": stat.st_size,
            "modified": stat.st_mtime,
            "mode": oct(stat.st_mode)[-3:]  # Last 3 digits of permissions
        }
        file_index["files"].append(file_info)
        file_index["total_size"] += stat.st_size
    
    return file_index


def encrypt_file_data(file_path: Path, key: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    """
    Encrypt a single file
    
    Args:
        file_path: Path to file
        key: AES encryption key
        
    Returns:
        Tuple of (iv, hmac_tag, ciphertext, file_metadata)
    """
    with open(file_path, 'rb') as f:
        file_data = f.read()
    
    # Generate random IV
    iv = secrets.token_bytes(IV_SIZE)
    
    # Encrypt
    ciphertext, hmac_tag = encrypt_data(file_data, key, iv)
    
    # Get file metadata
    stat = file_path.stat()
    metadata = {
        "size": stat.st_size,
        "modified": stat.st_mtime
    }
    
    return iv, hmac_tag, ciphertext, metadata


def build_encrypted_container(
    kyber_ciphertext: bytes,
    salt: bytes,
    iv: bytes,
    hmac_tag: bytes,
    encrypted_data: bytes
) -> bytes:
    """
    Build the final encrypted container
    
    Args:
        kyber_ciphertext: Kyber ciphertext
        salt: PBKDF2 salt
        iv: AES IV
        hmac_tag: HMAC tag
        encrypted_data: Encrypted file data
        
    Returns:
        Container as bytes
    """
    # Container structure: [kyber_ciphertext | salt | iv | hmac_tag | encrypted_data]
    container = b''.join([
        kyber_ciphertext,
        salt,
        iv,
        hmac_tag,
        encrypted_data
    ])
    
    return container


def encrypt_files(source_path: Path, output_path: Path, password: str) -> None:
    """
    Main encryption function
    
    Args:
        source_path: Path to file or directory to encrypt
        output_path: Path to save encrypted container
        password: User password
    """
    print(f"Starting encryption of: {source_path}")
    
    # Generate Kyber key pair
    print("Generating Kyber-1024 key pair...")
    private_key, public_key = generate_kyber_keypair()
    
    # Generate random seed
    seed = secrets.token_bytes(32)
    
    # Encapsulate seed with Kyber
    print("Encapsulating seed with Kyber public key...")
    kyber_ciphertext, seed_key = encapsulate_with_kyber(public_key)
    
    # Generate PBKDF2 salt
    salt = secrets.token_bytes(SALT_SIZE)
    
    # Derive password key
    print("Deriving encryption key from password...")
    password_key = generate_password_key(password, salt)
    
    # Combine keys (XOR)
    aes_key = bytes([seed_key[i] ^ password_key[i] for i in range(AES_KEY_SIZE)])
    
    # Collect files to encrypt
    print("Collecting files...")
    files = collect_files(source_path)
    print(f"Found {len(files)} files to encrypt")
    
    # Create file index
    file_index = create_file_index(files)
    
    # Encrypt each file
    print("Encrypting files...")
    all_encrypted_data = b''
    file_infos = []
    
    for i, (source_path, relative_path) in enumerate(files):
        try:
            iv, hmac_tag, ciphertext, metadata = encrypt_file_data(source_path, aes_key)
            file_info = {
                "name": relative_path.as_posix(),
                "iv": base64.b64encode(iv).decode('ascii'),
                "hmac": base64.b64encode(hmac_tag).decode('ascii'),
                "size": metadata["size"],
                "modified": metadata["modified"]
            }
            file_infos.append(file_info)
            
            # Progress feedback
            if i % 10 == 0:
                print(f"  Progress: {i+1}/{len(files)} files encrypted")
            
        except Exception as e:
            print(f"  Warning: Could not encrypt {source_path}: {e}")
            continue
    
    # Build encrypted data structure
    index_data = json.dumps(file_infos, indent=2).encode('utf-8')
    
    # Generate IV for index
    index_iv = secrets.token_bytes(IV_SIZE)
    
    # Encrypt index
    index_ciphertext, index_hmac = encrypt_data(index_data, aes_key, index_iv)
    
    # Build encrypted data section: [index_iv | index_ciphertext | index_hmac | file_data...]
    encrypted_data = b''.join([
        index_iv,
        index_ciphertext,
        index_hmac,
    ])
    
    for i, (source_path, relative_path) in enumerate(files):
        if i < len(file_infos):
            with open(source_path, 'rb') as f:
                file_data = f.read()
            iv, hmac_tag, ciphertext, _ = encrypt_file_data(source_path, aes_key)
            encrypted_data += b''.join([
                len(ciphertext).to_bytes(4, 'big'),  # 4 bytes for ciphertext length
                iv,
                hmac_tag,
                ciphertext
            ])
    
    # Build final container
    # Use the index IV and HMAC for the container authentication
    print("Building encrypted container...")
    container = build_encrypted_container(kyber_ciphertext, salt, index_iv, index_hmac, encrypted_data)
    
    # Save container
    with open(output_path, 'wb') as f:
        f.write(container)
    
    # Save public key
    with open(output_path.parent / PUBLIC_KEY_NAME, 'wb') as f:
        f.write(public_key)
    
    # Save private key to keys directory
    keys_dir = output_path.parent / "keys"
    keys_dir.mkdir(exist_ok=True)
    with open(keys_dir / PRIVATE_KEY_NAME, 'wb') as f:
        f.write(private_key)
    
    print(f"\nEncryption complete!")
    print(f"Encrypted container: {output_path}")
    print(f"Public key: {output_path.parent / PUBLIC_KEY_NAME}")
    print(f"Private key: {keys_dir / PRIVATE_KEY_NAME}")
    print("Store kyber_private.key securely offline!")


def validate_password_strength(password: str) -> bool:
    """
    Validate password strength
    
    Args:
        password: Password to validate
        
    Returns:
        True if password meets requirements
    """
    if len(password) < 12:
        return False
    
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password)
    
    return has_upper and has_lower and has_digit and has_special


def check_elevated_permissions() -> bool:
    """
    Check if running with elevated permissions (sudo/admin)
    
    Returns:
        True if elevated permissions detected, False otherwise
    """
    import os
    import sys
    
    if sys.platform == 'win32':
        # On Windows, check if running as administrator
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False
    else:
        # On Unix-like systems, check if running as root
        return os.geteuid() == 0


def request_elevated_permissions() -> bool:
    """
    Request elevated permissions if not already running with them
    
    Returns:
        True if permissions granted, False otherwise
    """
    if check_elevated_permissions():
        return True
    
    if sys.platform == 'win32':
        import ctypes
        try:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            return True
        except:
            print("Error: Administrator privileges required to write to USB drive")
            return False
    else:
        print("Error: Root privileges required to write to USB drive")
        print("Please run with sudo or as root")
        return False


def check_usb_space(path: Path, required_size: int) -> None:
    """
    Check if USB has enough space

    Args:
        path: Path to check space on
        required_size: Required space in bytes
        
    Raises:
        USBEncryptionError: If not enough space
    """
    try:
        free_space = path.stat().f_frsize * path.stat().f_bavail
        if free_space < required_size * 2:  # Require 2x space for safety
            raise USBEncryptionError(f"Not enough space on USB. Required: {required_size}, Available: {free_space}")
    except Exception as e:
        raise USBEncryptionError(f"Could not check USB space: {e}")


def main():
    """Main entry point for encryption"""
    check_dependencies()
    
    print("=" * 60)
    print("USB Encryptor - Hybrid Kyber + AES-256")
    print("=" * 60)
    
    # Get source path
    source_path = input("Enter path to file or folder to encrypt: ").strip()
    source_path = Path(source_path)
    
    if not source_path.exists():
        print(f"Error: Path does not exist: {source_path}")
        sys.exit(1)
    
    # Get output path
    output_path = input("Enter output path for encrypted container: ").strip()
    output_path = Path(output_path)
    
    if output_path.exists():
        confirm = input(f"Warning: {output_path} already exists. Overwrite? (y/n): ").strip().lower()
        if confirm != 'y':
            print("Aborted.")
            sys.exit(0)
    
    # Get password securely (doesn't echo input)
    import getpass
    password = getpass.getpass("Enter encryption password (min 12 chars): ").strip()
    
    if not validate_password_strength(password):
        print("Password must be at least 12 characters and contain:")
        print("  - Uppercase and lowercase letters")
        print("  - Numbers and special characters")
        sys.exit(1)
    
    confirm_password = getpass.getpass("Confirm password: ").strip()
    if password != confirm_password:
        print("Error: Passwords do not match")
        sys.exit(1)
    
    # Check for elevated permissions before writing to USB
    if not request_elevated_permissions():
        print("Aborted: Elevated permissions required to write to USB drive")
        sys.exit(1)
    
    # Check USB space
    try:
        check_usb_space(output_path.parent, file_size(source_path))
    except USBEncryptionError as e:
        print(f"Error: {e}")
        sys.exit(1)
    
    # Encrypt
    try:
        encrypt_files(source_path, output_path, password)
    except Exception as e:
        print(f"Encryption failed: {e}")
        sys.exit(1)


def file_size(path: Path) -> int:
    """Calculate total size of file or directory"""
    if path.is_file():
        return path.stat().st_size
    
    total = 0
    for root, _, filenames in os.walk(path):
        for filename in filenames:
            total += (Path(root) / filename).stat().st_size
    
    return total


if __name__ == "__main__":
    main()
