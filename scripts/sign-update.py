#!/usr/bin/env python3
# 자동 업데이트용 update.txt 를 만들어요 (src/manifest.h 의 모양). 표준 라이브러리 + openssl 명령만 써요.
#
#   SBG_SIGN_KEY=<개인 키> scripts/sign-update.py <exe> <버전> <update.txt>   서명해요
#   scripts/sign-update.py --pub                                            SBG_SIGN_KEY 의 공개 키(128자)를 보여 줘요
#   scripts/sign-update.py --test-key <폴더>                                시험용 키를 새로 만들어요 (key.txt·pub.txt)
#
# 개인 키는 P-256 의 비밀 값 d 32바이트를 base64 로 적은 것이에요 (make-sign-key.ps1 이 만들어요).
# 화면·로그에 개인 키를 내보내지 않아요. openssl 에 넘길 때만 임시 파일(0600)에 잠깐 쓰고 바로 지워요.
import base64, hashlib, os, re, subprocess, sys, tempfile

OID_P256 = bytes.fromhex('a00a06082a8648ce3d030107')  # [0] prime256v1


def die(msg):
    print(f'::error::{msg}', file=sys.stderr)
    sys.exit(1)


def load_d():
    raw = os.environ.get('SBG_SIGN_KEY', '').strip()
    if not raw:
        die('SBG_SIGN_KEY 가 없어요')
    try:
        d = base64.b64decode(raw, validate=True)
    except Exception:
        die('SBG_SIGN_KEY 가 base64 가 아니에요')
    if len(d) != 32:
        die('SBG_SIGN_KEY 는 32바이트여야 해요')
    return d


def with_key(d, fn):
    # SEC1 ECPrivateKey (공개 키 없이) — openssl 이 공개 키를 계산해요
    der = bytes([0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]) + d + OID_P256
    fd, path = tempfile.mkstemp(prefix='sbgkey-', suffix='.der')
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, der)
        os.close(fd)
        return fn(path)
    finally:
        os.remove(path)


def run(args, data=None):
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        die('openssl 이 실패했어요: ' + r.stderr.decode(errors='replace').strip().splitlines()[-1:][0] if r.stderr else 'openssl 이 실패했어요')
    return r.stdout


def pub_hex(d):
    spki = with_key(d, lambda p: run(['openssl', 'ec', '-inform', 'DER', '-in', p, '-pubout', '-outform', 'DER']))
    point = spki[-65:]
    if point[0] != 4:
        die('공개 키 모양이 이상해요')
    return point[1:].hex()


def der_int(b, i):
    if b[i] != 0x02:
        die('서명 모양이 이상해요')
    n = b[i + 1]
    v = int.from_bytes(b[i + 2:i + 2 + n], 'big')
    return v, i + 2 + n


def sign(d, msg):
    der = with_key(d, lambda p: run(['openssl', 'dgst', '-sha256', '-keyform', 'DER', '-sign', p], msg))
    if der[0] != 0x30:
        die('서명 모양이 이상해요')
    i = 2 if der[1] < 0x80 else 3
    r, i = der_int(der, i)
    s, _ = der_int(der, i)
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def main():
    a = sys.argv[1:]
    if a == ['--pub']:
        print(pub_hex(load_d()))
        return
    if len(a) == 2 and a[0] == '--test-key':
        os.makedirs(a[1], exist_ok=True)
        d = os.urandom(32)
        with open(os.path.join(a[1], 'key.txt'), 'w') as f:
            f.write(base64.b64encode(d).decode())
        os.environ['SBG_SIGN_KEY'] = base64.b64encode(d).decode()
        with open(os.path.join(a[1], 'pub.txt'), 'w') as f:
            f.write(pub_hex(d))
        return
    if len(a) != 3:
        die('쓰는 법: sign-update.py <exe> <버전> <update.txt>')
    exe, ver, out = a
    if not re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', ver):
        die(f'버전 모양이 이상해요: {ver}')
    d = load_d()
    with open(exe, 'rb') as f:
        h = hashlib.sha256(f.read()).hexdigest()
    msg = f'sbg-update 1\nversion {ver}\nsha256 {h}\n'.encode()
    sig = sign(d, msg)
    with open(out, 'wb') as f:
        f.write(msg + b'sig ' + sig.hex().encode() + b'\n')


main()
