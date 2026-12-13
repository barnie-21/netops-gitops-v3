# Network GitOps Security Pipeline (v3)

**Barnabas Morris · ENPM818 Network Automation · December 2026**

## What it does
The network is stored as code in Git. Every change goes through a pipeline that:
1. **Checks it before deploying.** Batfish runs 40 security and routing tests.
2. **Deploys it one site at a time**, branch offices first and headquarters last.
3. **Tests it on the live network**, and **automatically undoes it** if something breaks.

## The network
A company with 3 sites, built in Containerlab:
* **Headquarters:** internet edge, 2 core routers, data center (web, app, database)
* **2 branch offices** connected through a WAN
* **2 internet providers**, so the website stays up if one fails

## Results
| | |
|---|---|
| Batfish checks before deploy | 38 passed, 2 skipped |
| Live tests after deploy | 22 passed |
| Bad change on purpose | Caught and rolled back automatically in 36 seconds |
| Internet link cut on purpose | Website stayed up through the backup provider |

The full write-up is in `Network-GitOps-v3-Report.docx`.

## Folders
* `Network-GitOps-v3-Report.docx` is the project report.
* `project/` holds the source code.
* `docs/` holds the slides.

GitHub repo : https://github.com/barnie-21/netops-gitops-v3

## How to replicate

### What you need
* Windows 11 with **WSL 2** and at least **24 GB of memory** for WSL
* **Docker** and **Containerlab** (0.81 or newer) inside WSL
* The **Arista cEOS 4.36.2F** image. Download it from arista.com (free account), then import it:
  `docker import cEOS64-lab-4.36.2F.tar.xz ceos:4.36.2F`
* **Python 3.11** and **git**

### 1. Give WSL enough memory
In PowerShell:
```powershell
"[wsl2]`nmemory=24GB`nprocessors=8" | Set-Content -Encoding ascii $env:USERPROFILE\.wslconfig
wsl --shutdown
```

### 2. Copy the project into WSL and install Python packages
```bash
cp -r /mnt/c/<path-to-this-folder>/project ~/netops-gitops-v3
cd ~/netops-gitops-v3
python3 -m venv ~/.venvs/netops3
source ~/.venvs/netops3/bin/activate
pip install -r requirements.txt
```

### 3. Start Batfish and pull the host image
```bash
docker run -d --name batfish --restart unless-stopped -p 9996:9996 -p 9997:9997 batfish/allinone
docker pull wbitt/network-multitool:alpine-extra
```

### 4. Build the configs and start the lab
```bash
python scripts/render.py
sudo containerlab deploy -t lab/topology.clab.yml
```
Wait 3–5 minutes for the 9 routers to boot. You can view the lab with:
```bash
sudo containerlab graph -t lab/topology.clab.yml     # then open http://localhost:50080
```

### 5. Configure the network (first build)
```bash
python scripts/pipeline_deploy.py --no-canary
```
Expected: `22 passed` and `all sites verified on the live network - saved`.

### 6. Run the checks
```bash
python -m pytest tests/batfish -q      # 38 passed, 2 skipped
python -m pytest tests/post -q         # 22 passed
```

### 7. Try it
```bash
bash demo/5-failover.sh                # cut the main internet link; the website stays up
python scripts/pipeline_deploy.py      # deploy again, site by site
```

### 8. Optional: GitHub CI/CD
```bash
git init -b main && git add -A && git commit -m "<your message>"
gh auth login
bash scripts/setup/github.sh netops-gitops-v3
```
This creates a private repository, a self-hosted runner and the workflows. After that, every pull request
is checked by Batfish and every merge is deployed automatically. Demo scripts for pull requests are in `demo/`.
