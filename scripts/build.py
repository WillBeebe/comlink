import argparse,hashlib,json,os,re,subprocess
from pathlib import Path
root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description='Build an immutable candidate client release; pin only after publication.')
p.add_argument('--version',required=True)
p.add_argument('--out',type=Path,required=True)
a=p.parse_args()
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[0-9]+)?',a.version):raise RuntimeError('explicit semver version required')
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
gomod=(root/'go.mod').read_text()
if re.search(r'(?m)^\s*replace\s+',gomod): raise RuntimeError('release builds must not contain local replace directives in go.mod')
nexum_match=re.search(r'(?m)^\s*github\.com/WillBeebe/nexum/v3\s+(v[^\s]+)',gomod)
if not nexum_match: raise RuntimeError('github.com/WillBeebe/nexum/v3 dependency required in go.mod')
nexum_version=nexum_match.group(1)
env=dict(os.environ,CGO_ENABLED='0',GOWORK='off',GOFLAGS='-p=2')
def run(args,**kw):return subprocess.check_output(args,cwd=root,env=env,text=True,**kw)
modules=run(['go','list','-deps','-f','{{if .Module}}{{.Module.Path}}|{{.Module.Dir}}{{end}}','./cmd/comlink'])
notices=[]
for line in sorted(set(modules.splitlines())):
 if not line or line.startswith('github.com/WillBeebe/comlink|'):continue
 name,path=line.split('|',1);folder=Path(path)
 files=[p for p in folder.iterdir() if p.is_file() and p.name.upper() in ('LICENSE','LICENSE.TXT','LICENSE.MD','COPYING','NOTICE','NOTICE.TXT','AUTHORS')]
 if not files:raise RuntimeError('missing notices for '+name)
 notices.append('\n===== '+name+' =====\n'+''.join('\n'+p.name+'\n'+p.read_text() for p in sorted(files)))
(out/'THIRD_PARTY_NOTICES.txt').write_text('Third-party dependencies of the Comlink client.\n'+''.join(notices))
artifacts={}
for system in ['linux','darwin']:
 for arch in ['amd64','arm64']:
  name=f'comlink-{system}-{arch}'
  subprocess.run(['go','build','-mod=readonly','-trimpath','-buildvcs=false','-ldflags=-s -w -X main.version='+a.version,'-o',str(out/name),'./cmd/comlink'],cwd=root,env=dict(env,GOOS=system,GOARCH=arch),check=True)
  artifacts[name]=hashlib.sha256((out/name).read_bytes()).hexdigest()
metadata={'version':a.version,'event_version':1,'client_only_commands':True,'nexum_version':nexum_version,'go_version':run(['go','version']).strip(),'artifacts':artifacts,'private_beta':False,'source_build_requires_private_nex':False}
(out/'release.json').write_text(json.dumps(metadata,indent=2,sort_keys=True)+'\n')
files=sorted(p for p in out.iterdir() if p.name!='SHA256SUMS')
(out/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in files))
pin=hashlib.sha256((out/'SHA256SUMS').read_bytes()).hexdigest()
(out/'candidate-release-lock.json').write_text(json.dumps({'tag':'v'+a.version,'manifest_sha256':pin},indent=2)+'\n')
print(json.dumps({'manifest_sha256':pin,'artifacts':artifacts}))
