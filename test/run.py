"""Integration suite. Requires Java and precompiled Negative.class (see README)."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib, os, secrets, shutil, subprocess as sp, time

root = Path(__file__).resolve().parents[1]
env = dict(os.environ, SFT_PASSWORD=secrets.token_urlsafe(24))
client, server = [str(root/'dist'/n) for n in ('Client.jar','Server.jar')]
testcp = os.pathsep.join([client, str(root/'build/test')])
def java(*args, ok=True):
    r = sp.run(['java', *map(str,args)],env=env,capture_output=True,timeout=60)
    if (r.returncode == 0) != ok:
        raise RuntimeError(r.stderr.decode(errors='replace'))
    return r.stdout.decode(errors='replace').strip()
def sha(p):
    return hashlib.sha256(p.read_bytes()).digest()

with TemporaryDirectory() as tmp:
    w = Path(tmp)
    c, s, inbox = [w/n for n in ('client','server','received')]
    for role, d in [('client',c),('server',s)]:
        java('-cp',client,'sft.Setup',role,d)
    for alias in ('rsa','ed'): shutil.copy(c/(alias+'.cer'),s)
    shutil.copy(s/'server.cer',c)
    proc = sp.Popen(['java','-jar',server,'127.0.0.1','0',str(s),str(inbox)],
                    env=env,stdout=sp.PIPE,stderr=sp.PIPE,text=True)
    try:
        line = proc.stdout.readline()
        if not line.startswith('READY '): raise RuntimeError(line)
        port = line.strip().split()[1]
        def send(path, cipher='aes', signer='Ed25519', keys=c, ok=True):
            return java('-jar',client,'localhost',port,keys,path,cipher,signer,ok=ok)
        def positive(label,path,cipher='aes',signer='Ed25519'):
            previous = set(inbox.iterdir())
            receipt = send(path,cipher,signer).split()[-1]
            assert set(inbox.iterdir()) == previous | {inbox/(receipt+'_'+path.name)}
            assert inbox/(receipt+'_'+path.name) not in previous
            assert sha(path) == sha(inbox/(receipt+'_'+path.name))
            print('PASS',label,flush=True)
        f = w/'данные 25.bin'; f.write_bytes(bytes(range(256))*257)
        for cipher in ['aes','chacha']:
            for signer in ['Ed25519','RSA-PSS']: positive(cipher+' / '+signer,f,cipher,signer)
        empty = w/'empty.bin'; empty.touch(); positive('empty',empty)
        positive('same name',f)
        boundary = w/'boundary.bin'
        with boundary.open('wb') as stream: stream.truncate(64*1024*1024)
        positive('64 MiB',boundary,'chacha','RSA-PSS')
        before = set(inbox.iterdir())
        for mode in ['changed','signature','nonce','path','limit','partial']:
            java('-cp',testcp,'sft.Negative',c,port,mode)
            for _ in range(100):
                if set(inbox.iterdir()) == before: break
                time.sleep(.02)
            assert set(inbox.iterdir()) == before
            print('PASS rejected',mode,flush=True)
        wrong = w/'wrong'; java('-cp',client,'sft.Setup','client',wrong)
        shutil.copy(s/'server.cer',wrong); send(f,keys=wrong,ok=False)
        assert set(inbox.iterdir()) == before
        print('PASS rejected foreign signer',flush=True)
        shutil.copy(c/'ed.cer',wrong/'server.cer')
        send(f,keys=wrong,ok=False)
        assert set(inbox.iterdir()) == before
        print('PASS rejected untrusted server',flush=True)
        positive('server still available',f)
        capture = os.environ.get('SFT_PANEL_IMAGE')
        receipt = java('-Djava.awt.headless=true','-cp',testcp,'sft.PanelCheck',
                       port,c,f,*([capture] if capture else []))
        assert sha(f) == sha(inbox/(receipt+'_'+f.name))
        print('PASS Swing panel: button to receipt',flush=True)
    finally:
        proc.terminate(); proc.wait(timeout=10)