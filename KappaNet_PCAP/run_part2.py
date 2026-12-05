"""Run Part 2 on Ubuntu, controlling Kali over key-authenticated SSH."""
import argparse
import datetime
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import zipfile
from lab import SENDER, SESSIONS
from process import extract
from traffic import request

BASE = Path(__file__).resolve().parent
FILTER = 'ip and tcp and src host 192.168.64.6 and dst host 192.168.64.8 and dst port 8000'

def stop(process):
    if process is not None and process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=10)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kali-user', required=True)
    p.add_argument('--kali-dir', default='KappaNet_PCAP', help='Project directory relative to Kali home, or absolute')
    p.add_argument('--smoke', action='store_true', help='Exercise automation with the short smoke session')
    a = p.parse_args()
    if os.geteuid() != 0 or 'SUDO_USER' not in os.environ:
        p.error('Run with sudo from your Ubuntu user account')
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]*', a.kali_user):
        p.error('Invalid Kali username')
    owner = pwd.getpwnam(os.environ['SUDO_USER'])
    ssh = ['sudo','-u',owner.pw_name,'-H','--preserve-env=SSH_AUTH_SOCK','ssh','-o','BatchMode=yes',
           '-o','ConnectTimeout=10','-o','ServerAliveInterval=10',
           '-o','ServerAliveCountMax=3',f'{a.kali_user}@{SENDER}']
    prefix = 'cd ' + shlex.quote(a.kali_dir) + ' && '
    subprocess.run(ssh+[prefix+"python3 -c 'import traffic'"],check=True)
    route = subprocess.check_output(['ip','-o','route','get',SENDER],text=True).split()
    iface = route[route.index('dev')+1]
    root = Path(tempfile.mkdtemp(prefix='run_'+datetime.datetime.now().strftime('%Y%m%d_%H%M%S')+'_',dir=BASE))
    raw = root/'raw'
    service = capture = remote = None
    try:
        try:
            request('192.168.64.8')
            print('Using existing HTTP service.',flush=True)
        except (OSError,ValueError):
            service_log = (root/'service.log').open('w')
            service = subprocess.Popen([sys.executable,str(BASE/'service.py')],stdout=service_log,stderr=subprocess.STDOUT)
            service_log.close()
            for _ in range(50):
                if service.poll() is not None:
                    raise RuntimeError('HTTP service failed. See service.log')
                try:
                    request('192.168.64.8')
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError('HTTP service did not become ready')
        sessions = ['smoke'] if a.smoke else [s for s in SESSIONS if SESSIONS[s][0]!='demo']
        print(f'Saving this attempt in {root}',flush=True)
        for session in sessions:
            folder = raw/session
            folder.mkdir(parents=True)
            log = folder/'tcpdump.log'
            with log.open('w') as stream:
                capture = subprocess.Popen(['tcpdump','-i',iface,'-p','-s','0','-U','-w',
                                            str(folder/'traffic.pcap'),FILTER],stderr=stream,stdout=stream)
            try:
                for _ in range(100):
                    if capture.poll() is not None:
                        raise RuntimeError(f'tcpdump failed. See {log}')
                    if 'listening on' in log.read_text():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError('tcpdump did not report readiness')
                # Separate remote directory per attempt avoids previous schedule conflicts.
                remote_root = 'automated_schedules/'+root.name
                command = prefix+'exec python3 traffic.py '+session+' --root '+shlex.quote(remote_root)
                print(f'Starting {session}. Keep both VMs awake.',flush=True)
                with (folder/'sender.log').open('w') as sender_log:
                    remote = subprocess.Popen(ssh+[command],stdout=sender_log,stderr=subprocess.STDOUT)
                    _,_,_,blocks,length = SESSIONS[session]
                    deadline = time.monotonic()+blocks*(length*10+40)+60
                    while remote.poll() is None:
                        if capture.poll() is not None:
                            raise RuntimeError('tcpdump exited during workload')
                        if time.monotonic()>deadline:
                            raise RuntimeError('Sender exceeded expected duration. See sender.log')
                        time.sleep(1)
                    if remote.returncode:
                        raise RuntimeError(f'Kali workload failed. See {folder/"sender.log"}')
                time.sleep(15)
            finally:
                stop(capture)
            if capture.returncode != 0:
                raise RuntimeError(f'tcpdump exited with {capture.returncode}. See {log}')
            drops = re.search(r'(\d+) packets dropped by kernel',log.read_text())
            if not drops or int(drops[1]):
                raise RuntimeError(f'Capture drop check failed. See {log}')
            schedule = subprocess.check_output(ssh+[prefix+'cat '+shlex.quote(remote_root+'/'+session+'/schedule.json')])
            json.loads(schedule)
            (folder/'schedule.json').write_bytes(schedule)
            extract(raw,session)
            print(f'Completed {session}.',flush=True)
        with zipfile.ZipFile(root/'captures.zip','x',zipfile.ZIP_DEFLATED) as z:
            for path in sorted(raw.rglob('*')):
                if path.is_file():
                    z.write(path,path.relative_to(root))
        print(f'Complete. Upload {root/"captures.zip"} with KappaNet_PCAP.zip to Colab.',flush=True)
    finally:
        stop(remote)
        stop(capture)
        stop(service)
        # Return all recordings to the account that invoked sudo.
        for path in root.rglob('*'):
            os.chown(path,owner.pw_uid,owner.pw_gid)
        os.chown(root,owner.pw_uid,owner.pw_gid)

if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('Stopped. Partial recordings are retained.',file=sys.stderr)
        sys.exit(130)
