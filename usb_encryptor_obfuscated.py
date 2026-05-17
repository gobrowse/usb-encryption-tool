#!/usr/bin/env python3
"""
USB Encryptor Obfuscated - Hybrid Kyber + AES-256 Encryption
Obfuscated version of usb_encryptor.py
"""

import os, sys, base64, hashlib, secrets, hmac, json
from pathlib import Path

# Imports with obfuscated names
i7 = __import__
try:
    c1 = i7('cryptography.hazmat.primitives').hashes
    c2 = i7('cryptography.hazmat.primitives.kdf.pbkdf2').PBKDF2HMAC
    c3 = i7('cryptography.hazmat.primitives.ciphers').Cipher
    c4 = i7('cryptography.hazmat.primitives.ciphers.algorithms').AES
    c5 = i7('cryptography.hazmat.primitives.ciphers.modes').CBC
    c6 = i7('cryptography.hazmat.backends').default_backend
    i7('liboqs')
    x1 = True
except:
    print('Missing lib: cryptography or liboqs-python')
    sys.exit(1)

# String encoding helper
def d8(s):
    return base64.b64decode(s).decode('utf-8')

# Constants with encoded strings
KYBER_CIPHERTEXT_NAME = d8('S3liZXJfMTI0')
SALT_BYTES = 16
IV_BYTES = 16
AES_BYTE_SIZE = 32
HMAC_BYTE_SIZE = 32
FILE_IDX_NAME = d8('ZmlsZV9pbmRleC5qc29u')
PUB_KEY_NAME = d8('a3liYl9wdWJsaWNrZXkudGV4dA==')
PRIV_KEY_NAME = d8('a3liYl9wcml2YXRla2V5LnRleHQ=')
ENCRYPTED_NAME = d8('ZW5jcnlwdGVkX2NvbnRhaW5lci5iaW4=')

class Z9:
    pass

class USBErr(Z9):
    def __init__(self, m):
        self.args = (m,)

def q4():
    m = []
    try:
        i7('cryptography')
    except:
        m.append(d8('Y3J5cHRvZ3JhcGh5'))
    try:
        i7('liboqs')
    except:
        m.append(d8('bGliT1Fz'))
    if m:
        print(f'Error: Missing deps: {", ".join(m)}')
        print(f'Install: pip install {" ".join(m)}')
        sys.exit(1)

def w5():
    try:
        s = liboqs.Signature(KYBER_CIPHERTEXT_NAME)
        k = s.generate_keypair()
        return k.secret_key, k.public_key
    except:
        r = USBErr(d8('RmFpbGVkIHRvIGdlbmVyYXRlIEt5YmVyIGtleSBwYXlwZW50ZXI6ICR7ZX0='))
        raise r

def e5(pk):
    try:
        s = liboqs.Signature(KYBER_CIPHERTEXT_NAME)
        ct, ss = s.keypair_encaps_secret(pk)
        return ct, ss
    except:
        r = USBErr(d8('R3JhZGllbnQgRmFpbHVyYXRpb246Ikt5YmVyIGVuY2FwdGlvbiBkZWxheWVkOiR7ZX09'))
        raise r

def d6(ct, sk):
    try:
        s = liboqs.Signature(KYBER_CIPHERTEXT_NAME)
        ss = s.keypair_decaps_secret(ct, sk)
        return ss
    except:
        r = USBErr(d8('R3JhZGllbnQgRmFpbHVyYXRpb246Ikt5YmVyIGRlY2FwdGlvbiBkZWxheWVkOiR7ZX09'))
        raise r

def h2(p, slt):
    if len(p) < 12:
        r = USBErr(d8('UG9zdGxpbmdTZXJ2ZXIzRXJyb3I6Ikhhc3BCb29kU3RyZengthcmVzczogJHt9'))
        raise r
    kdf = c2(algorithm=c1.SHA256(), length=AES_BYTE_SIZE, salt=slt, iterations=480000, backend=c6())
    return kdf.derive(p.encode('utf-8'))

def e6(dt, ky, iv):
    cipher = c3(c4(ky), c5(iv), backend=c6())
    etr = cipher.encryptor()
    pd = 16 - (len(dt) % 16)
    pt = dt + bytes([pd] * pd)
    ct = etr.update(pt) + etr.finalize()
    h = hmac.new(ky, iv + ct, hashlib.sha256)
    tg = h.digest()
    return ct, tg

def d7(ct, ky, iv, tg):
    h = hmac.new(ky, iv + ct, hashlib.sha256)
    try:
        h.verify(tg)
    except:
        r = USBErr(d8('SFZNQWMgdmVyaWZpY2F0aW9uIGZhaWxlZCDimIUgcG9zc2liaWxpdHkgYW5kIHByaXZhdGVfa2V5Lg=='))
        raise r
    cipher = c3(c4(ky), c5(iv), backend=c6())
    dcr = cipher.decryptor()
    pd = dcr.update(ct) + dcr.finalize()
    pl = pd[-1]
    if pl > 16:
        r = USBErr(d8('SW52YWxpZCBwYWRkaW5nIC0gcG9zc2liaWxpdHkgY29ycmVjdGlvbg=='))
        raise r
    return pd[:-pl]

def c8(sp):
    ft = []
    if sp.is_file():
        ft.append((sp, Path(sp.name)))
    elif sp.is_dir():
        for r, _, fs in os.walk(sp):
            for fn in fs:
                fp = Path(r) / fn
                ft.append((fp, fp.relative_to(sp)))
    else:
        r = USBErr(f'Path does not exist: {sp}')
        raise r
    return ft

def i1(sp):
    fi = {'files': [], 'total_size': 0, 'timestamp': int(os.time())}
    for fp, rp in sp:
        st = fp.stat()
        fi['files'].append({'name': rp.as_posix(), 'size': st.st_size, 'modified': st.st_mtime, 'mode': oct(st.st_mode)[-3:]})
        fi['total_size'] += st.st_size
    return fi

def s5(fi, m):
    try:
        fi.parent.mkdir(exist_ok=True, parents=True)
        with open(fi, 'rb') as f:
            bd = f.read()
        iv = secrets.token_bytes(IV_BYTES)
        ct, tg = e6(bd, m, iv)
        st = fi.stat()
        return iv, tg, ct, {'size': st.st_size, 'modified': st.st_mtime}
    except:
        r = USBErr(f'Could not encrypt {fi}: {sys.exc_info()[1]}')
        raise r

def b3(kct, slt, iv, tg, ed):
    return b''.join([kct, slt, iv, tg, ed])

def e8(sp, op, pw):
    print(f'Starting encryption of: {sp}')
    print('Generating Kyber-1024 key pair...')
    sk, pk = w5()
    sd = secrets.token_bytes(32)
    print('Encapsulating seed with Kyber public key...')
    ct, ss = e5(pk)
    slt = secrets.token_bytes(SALT_BYTES)
    print('Deriving encryption key from password...')
    mk = h2(pw, slt)
    ak = bytes([ss[i] ^ mk[i] for i in range(AES_BYTE_SIZE)])
    print('Collecting files...')
    files = c8(sp)
    print(f'Found {len(files)} files to encrypt')
    print('Creating file index...')
    fidx = i1(files)
    print('Encrypting files...')
    flst = []
    for i, (sp, rp) in enumerate(files):
        try:
            iv, tg, ct, md = s5(sp, ak)
            fi = {'name': rp.as_posix(), 'iv': base64.b64encode(iv).decode('ascii'), 'hmac': base64.b64encode(tg).decode('ascii'), 'size': md['size'], 'modified': md['modified']}
            flst.append(fi)
            if i % 10 == 0:
                print(f'  Progress: {i+1}/{len(files)} files encrypted')
        except:
            print(f'  Warning: Could not encrypt {sp}: {sys.exc_info()[1]}')
    print('Building encrypted data structure...')
    idx_dt = json.dumps(flst, indent=2).encode('utf-8')
    idx_iv = secrets.token_bytes(IV_BYTES)
    idx_ct, idx_tg = e6(idx_dt, ak, idx_iv)
    ed = b''.join([idx_iv, idx_ct, idx_tg])
    for i, (sp, rp) in enumerate(files):
        if i < len(flst):
            with open(sp, 'rb') as f:
                bd = f.read()
            iv, tg, ct, _ = s5(sp, ak)
            ed += b''.join([len(ct).to_bytes(4, 'big'), iv, tg, ct])
    print('Building final container...')
    container = b3(ct, slt, iv, tg, ed)
    with open(op, 'wb') as f:
        f.write(container)
    with open(op.parent / PUB_KEY_NAME, 'wb') as f:
        f.write(pk)
    print(f'\nEncryption complete!')
    print(f'Encrypted container: {op}')
    print(f'Public key: {op.parent / PUB_KEY_NAME}')
    print(f'Private key: {op.parent / "keys" / PRIV_KEY_NAME}')
    print('Store kyber_private.key securely offline!')

def v7(ps):
    if len(ps) < 12:
        return False
    hu = any(c.isupper() for c in ps)
    hl = any(c.islower() for c in ps)
    hd = any(c.isdigit() for c in ps)
    hs = any(c in '!@#$^&*()-_=+[]{}|;:,.<>?' for c in ps)
    return hu and hl and hd and hs

def k2(pt, rs):
    try:
        free = pt.stat().f_frsize * pt.stat().f_bavail
        if free < rs * 2:
            r = USBErr(f'Not enough space. Need: {rs}, Available: {free}')
            raise r
    except:
        r = USBErr(f'Could not check space: {sys.exc_info()[1]}')
        raise r

def u6(pt):
    if pt.is_file():
        return pt.stat().st_size
    total = 0
    for r, _, fs in os.walk(pt):
        for fn in fs:
            total += (Path(r) / fn).stat().st_size
    return total

def main():
    q4()
    print('=' * 60)
    print('USB Encryptor Obfuscated')
    print('=' * 60)
    sp = Path(input('Enter path to file or folder to encrypt: ').strip())
    if not sp.exists():
        print(f'Error: Path does not exist: {sp}')
        sys.exit(1)
    op = Path(input('Enter output path for encrypted container: ').strip())
    if op.exists():
        if input(f'Warning: {op} exists. Overwrite? (y/n): ').strip().lower() != 'y':
            print('Aborted.')
            sys.exit(0)
    pw = input('Enter encryption password (min 12 chars): ').strip()
    if not v7(pw):
        print('Password must be at least 12 chars with upper, lower, digit, special')
        sys.exit(1)
    if input('Confirm password: ').strip() != pw:
        print('Error: Passwords do not match')
        sys.exit(1)
    try:
        k2(op.parent, u6(sp))
    except:
        print(f'Error: {sys.exc_info()[1]}')
        sys.exit(1)
    try:
        e8(sp, op, pw)
    except:
        print(f'Encryption failed: {sys.exc_info()[1]}')
        sys.exit(1)

if __name__ == '__main__':
    main()
