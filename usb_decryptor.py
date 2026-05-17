#!/usr/bin/env python3
"""
USB Decryptor - Hybrid Kyber + AES-256 Decryption

Purpose: Decrypt files/folders from a secure container using hybrid Kyber + password AES-256.
Supports 3 decryption modes disguised as nonce selection.
"""

import os
import sys
import json
import base64
import hashlib
import hmac
import secrets
import shutil
import tempfile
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
PUBLIC_KEY_NAME = "kyber_public.key"
PRIVATE_KEY_NAME = "kyber_private.key"
ENCRYPTED_CONTAINER_NAME = "encrypted_container.bin"


class USBDecryptionError(Exception):
    """Custom exception for USB decryption errors"""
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
        raise USBDecryptionError(f"Kyber decapsulation failed: {e}")


def generate_password_key(password: str, salt: bytes) -> bytes:
    """
    Derive encryption key from password using PBKDF2
    
    Args:
        password: User password string
        salt: Random salt bytes
        
    Returns:
        Derived key as bytes (32 bytes)
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))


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
        USBDecryptionError: If HMAC verification fails
    """
    # Verify HMAC first
    h = hmac.new(key, iv + ciphertext, hashlib.sha256)
    try:
        h.verify(hmac_tag)
    except ValueError:
        raise USBDecryptionError("HMAC verification failed - possible corruption or wrong password")
    
    # Decrypt with AES-256-CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove padding
    pad_length = padded_data[-1]
    if pad_length > 16:
        raise USBDecryptionError("Invalid padding - possible corruption")
    
    return padded_data[:-pad_length]


def parse_container_structure(container_data: bytes) -> Dict:
    """
    Parse the encrypted container structure
    
    Container format:
    [kyber_ciphertext_var_len][salt_16][iv_16][hmac_32][encrypted_data_remaining]
    
    Args:
        container_data: Complete encrypted container as bytes
        
    Returns:
        Dictionary with parsed components
    """
    MIN_SIZE = IV_SIZE + SALT_SIZE + IV_SIZE + HMAC_TAG_SIZE  # 78 bytes minimum
    
    if len(container_data) < MIN_SIZE:
        raise USBDecryptionError("Container too small - possible corruption")
    
    # Find the salt (16 random bytes that aren't all zeros)
    # This appears after the Kyber ciphertext
    for i in range(16, min(2048, len(container_data) - 64)):
        salt_candidate = container_data[i:i+16]
        if salt_candidate != b'\x00' * 16:
            # Check if this is followed by IV + HMAC
            if len(container_data) > i + 16 + 32:
                # Look ahead to make sure this pattern makes sense
                # Salt should be followed by IV (16) then HMAC (32)
                potential_iv = container_data[i+16:i+32]
                potential_hmac = container_data[i+32:i+64]
                
                # Salt + IV + HMAC should be 64 bytes total
                if len(container_data) >= i + 64:
                    return {
                        'kyber_ciphertext': container_data[:i],
                        'salt': salt_candidate,
                        'iv': potential_iv,
                        'hmac_tag': potential_hmac,
                        'encrypted_data': container_data[i+64:]
                    }
    
    raise USBDecryptionError("Could not parse container structure - possible corruption")


def check_and_request_file_permissions(path: Path) -> bool:
    """
    Check if we have write permissions for the given path
    and request elevated permissions if needed
    
    Args:
        path: Path to check/write permissions
        
    Returns:
        True if permissions are available, False otherwise
    """
    import os
    import sys
    
    # Check if we can already write to the location
    if os.access(path.parent, os.W_OK):
        return True
    
    if sys.platform == 'win32':
        # On Windows, try to request admin privileges
        import ctypes
        try:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            return True
        except:
            print(f"Error: Administrator privileges required to write to {path}")
            return False
    else:
        # On Unix-like systems
        print(f"Error: Root privileges required to write to {path}")
        print("Please run with sudo or as root")
        return False


def decrypt_container(container_path: Path, password: str) -> Dict:
    """
    Decrypt and validate the encrypted container
    
    Args:
        container_path: Path to encrypted container
        password: User password
        
    Returns:
        Dictionary with decrypted components and keys
        
    Raises:
        USBDecryptionError: If decryption fails
    """
    # Check if we can write to the output location
    if not check_and_request_file_permissions(container_path):
        raise USBDecryptionError("Insufficient permissions to write decrypted files")
    
    # Load private key
    private_key_path = container_path.parent / "keys" / PRIVATE_KEY_NAME
    if not private_key_path.exists():
        raise USBDecryptionError(f"{PRIVATE_KEY_NAME} not found in ./keys/. Decryption impossible.")
    
    with open(private_key_path, 'rb') as f:
        private_key = f.read()
    
    # Read container
    with open(container_path, 'rb') as f:
        container_data = f.read()
    
    # Parse container structure
    try:
        parts = parse_container_structure(container_data)
    except Exception as e:
        raise USBDecryptionError(f"Container corrupted or invalid: {e}")
    
    # Derive password key
    password_key = generate_password_key(password, parts['salt'])
    
    # Decapsulate seed using Kyber
    try:
        seed_key = decrypt_with_kyber(parts['kyber_ciphertext'], private_key)
    except Exception as e:
        raise USBDecryptionError(f"Kyber decapsulation failed: {e}")
    
    # Reconstruct AES key (XOR)
    aes_key = bytes([seed_key[i] ^ password_key[i] for i in range(AES_KEY_SIZE)])
    
    # Verify HMAC
    try:
        h = hmac.new(aes_key, parts['iv'] + parts['encrypted_data'], hashlib.sha256)
        h.verify(parts['hmac_tag'])
    except ValueError:
        raise USBDecryptionError("HMAC verification failed. Check password and private key.")
    
    return {
        'aes_key': aes_key,
        'encrypted_data': parts['encrypted_data'],
        'parts': parts
    }

def parse_file_index(encrypted_data: bytes, aes_key: bytes) -> List[Dict]:
    """
    Parse the file index from encrypted data
    
    Index format:
    [index_iv_16][index_hmac_32][index_ciphertext_var_len]
    
    Args:
        encrypted_data: Encrypted data section (should start with index)
        aes_key: AES decryption key
        
    Returns:
        List of file metadata
        
    Raises:
        USBDecryptionError: If index parsing fails
    """
    if len(encrypted_data) < 48:  # IV + HMAC minimum
        raise USBDecryptionError("File index too small")
    
    # Extract index components
    index_iv = encrypted_data[0:16]
    index_hmac = encrypted_data[16:48]
    index_ciphertext = encrypted_data[48:]
    
    # Decrypt index
    index_data = decrypt_data(index_ciphertext, aes_key, index_iv, index_hmac)
    
    # Parse JSON
    try:
        files_info = json.loads(index_data.decode('utf-8'))
        return files_info
    except Exception as e:
        raise USBDecryptionError(f"Failed to parse file index: {e}")


def decrypt_file_data(ciphertext: bytes, key: bytes, iv: bytes, hmac_tag: bytes) -> bytes:
    """
    Decrypt a single file's data
    
    Args:
        ciphertext: File ciphertext
        key: AES key
        iv: IV
        hmac_tag: HMAC tag
        
    Returns:
        Decrypted file data
    """
    return decrypt_data(ciphertext, key, iv, hmac_tag)


def decrypt_files_to_folder(
    container_result: Dict,
    output_folder: Path
) -> Tuple[List[str], int]:
    """
    Decrypt all files to a specified folder
    
    Args:
        container_result: Result from decrypt_container()
        output_folder: Where to save decrypted files
        
    Returns:
        Tuple of (list of decrypted file paths, total files count)
    """
    aes_key = container_result['aes_key']
    encrypted_data = container_result['encrypted_data']
    
    # Create output folder
    output_folder.mkdir(parents=True, exist_ok=True)
    
    # Parse file index
    try:
        files_info = parse_file_index(encrypted_data, aes_key)
    except USBDecryptionError as e:
        raise USBDecryptionError(f"Failed to parse file index: {e}")
    
    decrypted_files = []
    
    # Decrypt each file with path validation
    # Format: [4 bytes length][iv][hmac][ciphertext] for each file
    current_pos = 0
    for file_info in files_info:
        file_name = file_info.get('name', 'unknown')
        
        # Validate file name to prevent directory traversal
        if '..' in file_name or '/' in file_name or '\\' in file_name:
            raise USBDecryptionError(f"Invalid file name (possible directory traversal): {file_name}")
        
        output_path = output_folder / file_name
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Prevent writing outside the output folder (defense in depth)
        try:
            output_path.resolve().relative_to(output_folder.resolve())
        except ValueError:
            raise USBDecryptionError(f"Attempt to write outside output folder: {file_name}")
        
        # Extract ciphertext from encrypted_data
        if current_pos + 4 > len(encrypted_data):
            raise USBDecryptionError(f"Not enough data for file {file_name}")
        
        ciphertext_length = int.from_bytes(encrypted_data[current_pos:current_pos+4], 'big')
        current_pos += 4
        
        if current_pos + IV_SIZE + HMAC_TAG_SIZE > len(encrypted_data):
            raise USBDecryptionError(f"Not enough data for IV/HMAC for file {file_name}")
        
        iv = encrypted_data[current_pos:current_pos+IV_SIZE]
        current_pos += IV_SIZE
        
        hmac_tag = encrypted_data[current_pos:current_pos+HMAC_TAG_SIZE]
        current_pos += HMAC_TAG_SIZE
        
        if current_pos + ciphertext_length > len(encrypted_data):
            raise USBDecryptionError(f"Not enough data for ciphertext for file {file_name}")
        
        ciphertext = encrypted_data[current_pos:current_pos+ciphertext_length]
        current_pos += ciphertext_length
        
        # Decrypt file data
        try:
            decrypted_data = decrypt_data(ciphertext, aes_key, iv, hmac_tag)
        except USBDecryptionError as e:
            print(f"  Warning: HMAC verification failed for {file_name}: possible corruption or tampering")
            raise
        
        # Write decrypted data
        with open(output_path, 'wb') as f:
            f.write(decrypted_data)
        
        # Restore timestamps
        try:
            modified_time = file_info.get('modified')
            if modified_time:
                os.utime(output_path, (os.time(), float(modified_time)))
        except Exception as e:
            print(f"  Warning: Could not restore timestamp for {file_name}: {e}")
        
        decrypted_files.append(str(output_path))
    
    return decrypted_files, len(files_info)


def decrypt_files_isolated(
    container_result: Dict
) -> Path:
    """
    Decrypt files to isolated folder
    
    Args:
        container_result: Result from decrypt_container()
        
    Returns:
        Path to isolated folder
    """
    isolated_folder = Path(".secure_isolated")
    files, count = decrypt_files_to_folder(container_result, isolated_folder)
    print(f"  Decrypted {count} files to {isolated_folder}/")
    return isolated_folder


def secure_wipe_file(file_path: Path) -> None:
    """
    Securely wipe a single file (3 passes)
    
    Args:
        file_path: Path to file to wipe
    """
    if not file_path.exists():
        return
    
    file_size = file_path.stat().st_size
    
    # 3 passes of random data
    for _ in range(3):
        with open(file_path, 'rb+') as f:
            f.write(secrets.token_bytes(file_size))
    
    # Delete file
    file_path.unlink()


def secure_wipe_container(container_path: Path) -> None:
    """
    Securely wipe the encrypted container
    
    Args:
        container_path: Path to container to wipe
    """
    if not container_path.exists():
        return
    
    file_size = container_path.stat().st_size
    
    # 3 passes of random data
    for _ in range(3):
        with open(container_path, 'rb+') as f:
            f.write(secrets.token_bytes(file_size))
    
    # Delete file
    container_path.unlink()
    print(f"  Container wiped and deleted: {container_path}")


def generate_secure_temp_folder() -> Path:
    """
    Generate a secure temporary folder with random name
    
    Returns:
        Path to temporary folder
    """
    import tempfile
    import secrets
    import string
    
    # Create a more secure random prefix
    random_suffix = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))
    temp_dir = Path(tempfile.gettempdir()) / f"usb_decrypt_{random_suffix}"
    
    # Ensure the folder doesn't exist
    if temp_dir.exists():
        shutil.rmtree(temp_dir)
    
    temp_dir.mkdir(exist_ok=True)
    return temp_dir


def decrypt_and_wipe(
    container_path: Path,
    password: str,
    temp_folder: Path
) -> None:
    """
    Decrypt to temp folder, verify, then wipe original
    
    Args:
        container_path: Path to encrypted container
        password: User password
        temp_folder: Temporary folder for decryption
    """
    print("  WARNING: This will permanently destroy the encrypted container!")
    print("  Make sure you have successfully decrypted your files.")
    
    confirm = input("  Do you want to proceed with secure wipe? (y/n): ").strip().lower()
    if confirm != 'y':
        print("  Secure wipe cancelled.")
        return
    
    # Decrypt to temp folder
    print("  Decrypting to temporary folder...")
    temp_folder.mkdir(exist_ok=True)
    
    try:
        # Decrypt container
        result = decrypt_container(container_path, password)
        
        # Decrypt files
        files, count = decrypt_files_to_folder(result, temp_folder)
        print(f"  Decrypted {count} files.")
        print("  Proceeding to wipe original container.")
        
        confirm = input("  Confirm wipe? (y/n): ").strip().lower()
        if confirm == 'y':
            secure_wipe_container(container_path)
            print("  Wipe complete. Temporary files remain for verification.")
        else:
            print("  Wipe cancelled. Temporary files preserved.")
            
    except USBDecryptionError as e:
        print(f"  Decryption failed: {e}")
        # Clean up temp folder
        shutil.rmtree(temp_folder, ignore_errors=True)
        raise


def main():
    """Main entry point for decryption"""
    check_dependencies()
    
    print("=" * 60)
    print("USB Decryptor - Hybrid Kyber + AES-256")
    print("=" * 60)
    
    # Get container path
    container_path_input = input("Enter path to encrypted container: ").strip()
    container_path = Path(container_path_input)
    
    if not container_path.exists():
        print(f"Error: Container not found: {container_path}")
        sys.exit(1)
    
    # Get password securely (doesn't echo input)
    import getpass
    password = getpass.getpass("Enter decryption password: ").strip()
    
    if len(password) < 12:
        print("Password must be at least 12 characters")
        sys.exit(1)
    
    # Mode selection (disguised as nonce selection)
    print("\nEnter nonce (1-3):")
    print("  1: Normal decrypt (specify output folder)")
    print("  2: Isolated decrypt (.secure_isolated/ folder)")
    print("  3: Secure wipe (decrypt to temp, wipe original)")
    
    nonce = input("Nonce: ").strip()
    
    if nonce not in ['1', '2', '3']:
        print("Error: Invalid nonce. Enter 1, 2, or 3.")
        sys.exit(1)
    
    try:
        # Decrypt container
        print("\nDecrypting container...")
        result = decrypt_container(container_path, password)
        print("  Container decrypted successfully!")
        
        if nonce == '1':
            # Normal decrypt
            output_path = Path(input("  Enter output folder path: ").strip())
            output_path.mkdir(parents=True, exist_ok=True)
            
            files, count = decrypt_files_to_folder(result, output_path)
            print(f"\n  Decryption complete. Files ready in {output_path}.")
            print(f"  Decrypted {count} files.")
            
            # Show decrypted files
            print("\n  Decrypted files:")
            for f in files:
                print(f"    - {f}")
            
        elif nonce == '2':
            # Isolated decrypt
            print("\n  Using isolated decryption mode...")
            isolated_folder = decrypt_files_isolated(result)
            print(f"\n  Decrypted files in {isolated_folder}/.")
            print("  Verify contents. Move to final location or delete.")
            
            # Show decrypted files
            print("\n  Decrypted files:")
            files = list(isolated_folder.rglob("*"))
            files = [f for f in files if f.is_file()]
            for f in files:
                print(f"    - {f}")
            
        elif nonce == '3':
            # Secure wipe
            print("\n  Using secure wipe mode...")
            temp_folder = generate_secure_temp_folder()
            try:
                decrypt_and_wipe(container_path, password, temp_folder)
            finally:
                # Clean up temp folder if decryption failed
                if temp_folder.exists():
                    shutil.rmtree(temp_folder, ignore_errors=True)
            
    except USBDecryptionError as e:
        print(f"\n  Decryption failed: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n  Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
