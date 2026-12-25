from flask import Flask, render_template, request, jsonify
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64, hashlib, json, re, secrets
from collections import Counter

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

def decode_text(mode, value):
    raw = value.strip()
    if mode == 'base64':
        return base64.b64decode(raw, validate=True).decode('utf-8', errors='replace')
    if mode == 'hex':
        return bytes.fromhex(re.sub(r'\s+', '', raw)).decode('utf-8', errors='replace')
    if mode == 'binary':
        bits = re.sub(r'[\s,]+', '', raw)
        if not bits or re.search(r'[^01]', bits) or len(bits) % 8:
            raise ValueError('Binary must contain complete 8-bit groups.')
        return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)).decode('utf-8', errors='replace')
    raise ValueError('Unsupported encoding.')

def caesar(text, shift):
    out = []
    for ch in text:
        if 'a' <= ch <= 'z': out.append(chr((ord(ch)-97-shift) % 26 + 97))
        elif 'A' <= ch <= 'Z': out.append(chr((ord(ch)-65-shift) % 26 + 65))
        else: out.append(ch)
    return ''.join(out)

def vigenere(text, key):
    key = re.sub('[^A-Za-z]', '', key).upper()
    if not key: raise ValueError('Enter a Vigenere key.')
    out, j = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch)-base-(ord(key[j % len(key)])-65)) % 26 + base)); j += 1
        else: out.append(ch)
    return ''.join(out)

def xor_decode(text, key):
    if not key: raise ValueError('Enter an XOR key.')
    data, k = text.encode(), key.encode()
    return bytes(b ^ k[i % len(k)] for i, b in enumerate(data)).decode('utf-8', errors='replace')

@app.get('/')
def home(): return render_template('index.html')

@app.post('/api/decode')
def decode():
    d = request.get_json(force=True)
    try: return jsonify(ok=True, result=decode_text(d['mode'], d.get('input', '')))
    except Exception as e: return jsonify(ok=False, error=str(e)), 400

@app.post('/api/classical')
def classical():
    d = request.get_json(force=True); mode=d.get('mode'); value=d.get('input','')
    try:
        if mode == 'caesar': result=[{'shift':s,'text':caesar(value,s)} for s in range(26)]
        elif mode == 'vigenere': result=vigenere(value,d.get('key',''))
        elif mode == 'xor': result=xor_decode(value,d.get('key',''))
        else: raise ValueError('Unknown cipher.')
        return jsonify(ok=True,result=result)
    except Exception as e: return jsonify(ok=False,error=str(e)),400

@app.post('/api/aes/encrypt')
def aes_encrypt():
    d=request.get_json(force=True)
    try:
        password=d.get('password','')
        if len(password)<8: raise ValueError('Password must be at least 8 characters.')
        salt,nonce=secrets.token_bytes(16),secrets.token_bytes(12)
        iterations=300000
        key=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,iterations,dklen=32)
        cipher=AESGCM(key).encrypt(nonce,d.get('input','').encode(),None)
        payload={'format':'KD-AESGCM-1','iterations':iterations,
          'salt':base64.b64encode(salt).decode(),'nonce':base64.b64encode(nonce).decode(),
          'ciphertext':base64.b64encode(cipher).decode()}
        return jsonify(ok=True,result=json.dumps(payload,indent=2))
    except Exception as e: return jsonify(ok=False,error=str(e)),400

@app.post('/api/aes/decrypt')
def aes_decrypt():
    d=request.get_json(force=True)
    try:
        p=json.loads(d.get('input',''))
        if p.get('format')!='KD-AESGCM-1': raise ValueError()
        iterations=int(p['iterations'])
        if not 100000<=iterations<=1000000: raise ValueError()
        salt=base64.b64decode(p['salt']); nonce=base64.b64decode(p['nonce'])
        cipher=base64.b64decode(p['ciphertext'])
        key=hashlib.pbkdf2_hmac('sha256',d.get('password','').encode(),salt,iterations,dklen=32)
        result=AESGCM(key).decrypt(nonce,cipher,None).decode('utf-8',errors='replace')
        return jsonify(ok=True,result=result)
    except Exception:
        return jsonify(ok=False,error='Decryption failed. Check the password and payload.'),400

@app.post('/api/analyze')
def analyze():
    d=request.get_json(force=True); value=d.get('input','')
    if not value: return jsonify(ok=False,error='Enter text to analyse.'),400
    compact=re.sub(r'\s+','',value); hints=[]
    if re.fullmatch(r'[01\s,]+',value) and len(re.sub(r'\D','',value))%8==0: hints.append('Possibly binary')
    if re.fullmatch(r'[0-9a-fA-F\s]+',value) and len(compact)%2==0: hints.append('Possibly hexadecimal')
    try:
        base64.b64decode(compact,validate=True)
        if len(compact)%4==0: hints.append('Possibly Base64')
    except Exception: pass
    if not hints: hints=['No obvious encoding detected']
    counts=Counter(c.upper() for c in value if c.isalpha()); total=sum(counts.values()) or 1
    freq=[f'{k}: {v} ({v*100/total:.1f}%)' for k,v in counts.most_common(12)]
    return jsonify(ok=True,length=len(value),sha256=hashlib.sha256(value.encode()).hexdigest(),hints=hints,frequency=freq)

@app.post('/api/hash')
def hashes():
    value=request.get_json(force=True).get('input','').encode()
    return jsonify(ok=True,hashes={n:hashlib.new(n,value).hexdigest() for n in ('md5','sha1','sha256','sha512')})

@app.errorhandler(413)
def too_large(_): return jsonify(ok=False,error='Maximum request size is 10 MB.'),413

if __name__=='__main__': app.run(host='127.0.0.1',port=5000,debug=False)
