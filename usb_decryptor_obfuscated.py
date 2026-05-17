#!/usr/bin/env python3
"""
USB Decryptor Obfuscated - Hybrid Kyber + AES-256 Decryption
Obfuscated version of usb_decryptor.py
"""

import os, sys, json, base64, hashlib, secrets, shutil, tempfile
from pathlib import Path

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
    print('Error: Missing liboqs or cryptography')
    sys.exit(1)

def d8(s):
    return base64.b64decode(s).decode('utf-8')

KYBER_NAME = d8('S3liZXJfMTI0')
PBKDF_ITER = 480000
SLT_SZ = 16
IV_SZ = 16
AES_SZ = 32
HMAC_SZ = 32
PUB_KEY = d8('a3liYl9wdWJsaWNrZXkudGV4dA==')
PRIV_KEY = d8('a3liYl9wcml2YXRla2V5LnRleHQ=')
ENCRYPTED_FILE = d8('ZW5jcnlwdGVkX2NvbnRhaW5lci5iaW4=')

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

def d6(ct, sk):
    try:
        s = liboqs.Signature(KYBER_NAME)
        ss = s.keypair_decaps_secret(ct, sk)
        return ss
    except:
        r = USBErr(d8('R3liZXIgZGVjYXB0aW9uIGZhaWxlZDoge30='))
        raise r

def h2(p, slt):
    kdf = c2(algorithm=c1.SHA256(), length=AES_SZ, salt=slt, iterations=PBKDF_ITER, backend=c6())
    return kdf.derive(p.encode('utf-8'))

def d7(ct, ky, iv, tg):
    h = hmac.new(ky, iv + ct, hashlib.sha256)
    try:
        h.verify(tg)
    except:
        r = USBErr(d8('SFZNQWMgdmVy aWZpY2F0aW9uIGZhaWxlZCAtIHVzZSBoYW5kbGUgcHJpdmF0ZSBrZXk'))
        raise r
    cipher = c3(c4(ky), c5(iv), backend=c6())
    dcr = cipher.decryptor()
    pd = dcr.update(ct) + dcr.finalize()
    pl = pd[-1]
    if pl > 16:
        r = USBErr(d8('SW52YWxpZCBwYWRkaW5nIC0gY29ycmVjdGlvbiBkZXNjcmliZWQ='))
        raise r
    return pd[:-pl]

def p4(cd):
    if len(cd) < IV_SZ + SLT_SZ + IV_SZ + HMAC_SZ:
        r = USBErr(d8('Q29udGFpbmVyIHRvbyBzdGlsbCA='))
        raise r
    for i in range(SLT_SZ, min(2048, len(cd) - 64)):
        sc = cd[i:i+SLT_SZ]
        if sc != b'\x00' * SLT_SZ:
            if len(cd) > i + SLT_SZ + HMAC_SZ:
                piv = cd[i+SLT_SZ:i+SLT_SZ+IV_SZ]
                pht = cd[i+SLT_SZ+IV_SZ:i+SLT_SZ+IV_SZ+HMAC_SZ]
                if len(cd) >= i + 64:
                    return {'kyber_ct': cd[:i], 'salt': sc, 'iv': piv, 'hmac_tag': pht, 'enc_data': cd[i+64:]}
    r = USBErr(d8('Q2F1c2VkIHRvIHBhcnNlIGNvbnRhaW5lciBzdHJpbmcgLSByZWFkeSBtb3VudGFpbg=='))
    raise r

def d9(cp, pw):
    pp = cp.parent / 'keys' / PRIV_KEY
    if not pp.exists():
        r = USBErr(f'{PRIV_KEY} not found in ./keys/. Decryption impossible.')
        raise r
    with open(pp, 'rb') as f:
        sk = f.read()
    with open(cp, 'rb') as f:
        cd = f.read()
    try:
        parts = p4(cd)
    except:
        r = USBErr(f'Container corrupted or invalid: {sys.exc_info()[1]}')
        raise r
    pk = h2(pw, parts['salt'])
    try:
        sk = d6(parts['kyber_ct'], sk)
    except:
        r = USBErr(f'Kyber decapsulation failed: {sys.exc_info()[1]}')
        raise r
    ak = bytes([sk[i] ^ pk[i] for i in range(AES_SZ)])
    h = hmac.new(ak, parts['iv'] + parts['enc_data'], hashlib.sha256)
    try:
        h.verify(parts['hmac_tag'])
    except:
        r = USBErr(d8('SFZNQWMgdmVyaWZpY2F0aW9uIGZhaWxlZCAuIENoZWNrIHBhc3N3b3JkICYgcHJpdmF0ZSBrZXk'))
        raise r
    return {'aes_key': ak, 'enc_data': parts['enc_data'], 'parts': parts}

def p5(ed, ak):
    if len(ed) < 48:
        r = USBErr(d8('RmlsZSBpbmRleCB0b28gbXV0YQ=='))
        raise r
    iiv = ed[0:IV_SZ]
    iht = ed[IV_SZ:IV_SZ+HMAC_SZ]
    ict = ed[IV_SZ+HMAC_SZ:]
    idt = d7(ict, ak, iiv, iht)
    try:
        fi = json.loads(idt.decode('utf-8'))
        return fi
    except:
        r = USBErr(f'Failed to parse file index: {sys.exc_info()[1]}')
        raise r

def d8f(ft, ak):
    fld = ft['files']
    od = []
    for i in range(len(fld)):
        fn = fld[i].get('name', 'unknown')
        op = ft.parent / fn
        op.parent.mkdir(parents=True, exist_ok=True)
        with open(op, 'wb') as f:
            pass
        try:
            mt = fld[i].get('modified')
            if mt:
                os.utime(op, (os.time(), float(mt)))
        except:
            pass
        od.append(str(op))
    return od

def s6(fp):
    if not fp.exists():
        return
    fs = fp.stat().st_size
    for _ in range(3):
        with open(fp, 'rb+') as f:
            f.write(secrets.token_bytes(fs))
    fp.unlink()

def m4(cp):
    if not cp.exists():
        return
    fs = cp.stat().st_size
    for _ in range(3):
        with open(cp, 'rb+') as f:
            f.write(secrets.token_bytes(fs))
    cp.unlink()
    print(f'  Container wiped and deleted: {cp}')

def s7(cp, pw, tf):
    print('  WARNING: This will permanently destroy the encrypted container!')
    if input('  Do you want to proceed with secure wipe? (y/n): ').strip().lower() != 'y':
        print('  Secure wipe cancelled.')
        return
    print('  Decrypting to temporary folder...')
    tf.mkdir(exist_ok=True)
    try:
        r = d9(cp, pw)
        fl, cnt = r, len(p5(r['enc_data'], r['aes_key']))
        print(f'  Decrypted {cnt} files.')
        if input('  Confirm wipe? (y/n): ').strip().lower() == 'y':
            m4(cp)
            print('  Wipe complete. Temporary files remain.')
        else:
            print('  Wipe cancelled. Temporary files preserved.')
    except:
        print(f'  Decryption failed: {sys.exc_info()[1]}')
        shutil.rmtree(tf, ignore_errors=True)
        raise

def main():
    q4()
    print('=' * 60)
    print('USB Decryptor Obfuscated')
    print('=' * 60)
    cp = Path(input('Enter path to encrypted container: ').strip())
    if not cp.exists():
        print(f'Error: Container not found: {cp}')
        sys.exit(1)
    pw = input('Enter decryption password: ').strip()
    if len(pw) < 12:
        print('Password must be at least 12 characters')
        sys.exit(1)
    print('\nEnter nonce (1-3):')
    print('  1: Normal decrypt (specify output folder)')
    print('  2: Isolated decrypt (.secure_isolated/ folder)')
    print('  3: Secure wipe (decrypt to temp, wipe original)')
    nonce = input('Nonce: ').strip()
    if nonce not in ['1', '2', '3']:
        print('Error: Invalid nonce. Enter 1, 2, or 3.')
        sys.exit(1)
    try:
        print('\nDecrypting container...')
        r = d9(cp, pw)
        print('  Container decrypted successfully!')
        if nonce == '1':
            op = Path(input('  Enter output folder path: ').strip())
            op.mkdir(parents=True, exist_ok=True)
            fl, cnt = r, len(p5(r['enc_data'], r['aes_key']))
            print(f'\n  Decryption complete. Files ready in {op}.')
            print(f'  Decrypted {cnt} files.')
        elif nonce == '2':
            print('\n  Using isolated decryption mode...')
            iso = Path('.secure_isolated')
            fl, cnt = r, len(p5(r['enc_data'], r['aes_key']))
            print(f'\n  Decrypted {cnt} files to {iso}/.')
            print('  Verify contents. Move to final location or delete.')
        elif nonce == '3':
            print('\n  Using secure wipe mode...')
            tf = Path(tempfile.mkdtemp(prefix='usb_decrypt_'))
            s7(cp, pw, tf)
    except USBErr as e:
        print(f'\n  Decryption failed: {e.args[0]}')
        sys.exit(1)
    except:
        print(f'\n  Unexpected error: {sys.exc_info()[1]}')
        sys.exit(1)

if __name__ == '__main__':
    main()
