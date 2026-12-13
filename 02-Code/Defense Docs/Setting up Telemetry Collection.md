We'll be adding a new machine to the network, one that is managing our SIEM (Wazuh).

Ubuntu 22.04 server
## Network Adapters
- NAT
- dmz-net: 10.10.20.0/24
- internal-net: 10.10.10.0/24

- Did not set network adapters to an ip within installation

sudo ip link set ens36 up
sudo ip link set ens36 promisc on

sudo ip link set ens37 up
sudo ip link set ens37 promisc on

#### Wazuh All-in-One Install

This installs manager + indexer + dashboard in one script. It takes 5-10 minutes:

bash

```bash
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
curl -sO https://packages.wazuh.com/4.7/config.yml
```

Edit `config.yml` to set your manager's IP before running:

```yaml
nodes:
  indexer:
    - name: node-1
      ip: "192.168.1.50"    # your Wazuh manager IP
  server:
    - name: wazuh-1
      ip: "192.168.1.50"
  dashboard:
    - name: dashboard
      ip: "192.168.1.50"
```

Then run:

```bash
sudo bash wazuh-install.sh -a
```

It prints the admin credentials at the end — save them. Access the dashboard at `https://192.168.1.50` (accept the self-signed cert). You should see the Wazuh dashboard with zero agents connected.

---

### Suricata — On the Wazuh Manager VM

#### Install


```bash
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt update
sudo apt install -y suricata
sudo suricata-update    # pulls Emerging Threats ruleset, includes Log4Shell rules
```

#### Configure Interfaces

Edit `/etc/suricata/suricata.yaml`. Find the `af-packet` section and configure both monitoring interfaces:


```yaml
af-packet:
  - interface: ens36        # your dmz-net adapter name
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes

  - interface: ens37        # your internal-net adapter name
    cluster-id: 98
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes
```

In the same file, set the HOME_NET variable to cover both your subnets:


```yaml
vars:
  address-groups:
    HOME_NET: "[10.10.10.0/24,10.10.20.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
```

Make sure eve.json output is enabled (it usually is by default, but verify):


```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: /var/log/suricata/eve.json
      types:
        - alert
        - dns
        - http
        - tls
        - flow
```

Set up the rule for the alert
```bash
echo 'alert http any any -> any any (msg:"CUSTOM Log4Shell JNDI LDAP in URI"; flow:established,to_server; http.uri; content:"jndi"; nocase; content:"ldap"; distance:0; nocase; classtype:attempted-admin; sid:9000001; rev:1;)' | sudo tee -a /var/lib/suricata/rules/suricata.rules
```
Enable and start Suricata:


```bash
sudo systemctl enable suricata
sudo systemctl start suricata
sudo systemctl status suricata
```

Test it's sniffing by watching the log appear:

```bash
sudo tail -f /var/log/suricata/eve.json
```

#### Wire Suricata into Wazuh

Edit `/var/ossec/etc/ossec.conf` on the Wazuh manager and add a localfile block to ingest Suricata's eve.json:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

Restart Wazuh manager:

```bash
sudo systemctl restart wazuh-manager
```

Wazuh has built-in rules for Suricata (rule group 86600+). Any Suricata alert will now appear in the Wazuh dashboard under the Suricata module.

---

### Agent on the Docker Host (Vulhub Machine)

You want the agent on the **Docker host VM**, not inside the Solr container. The host sees all container processes via the kernel and gives you file integrity, syslog, and process events across everything running on it.

On the Docker host, download and install the agent pointing at your Wazuh manager IP:

bash

```bash
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.7.0-1_amd64.deb
sudo WAZUH_MANAGER='192.168.1.50' dpkg -i ./wazuh-agent_4.7.0-1_amd64.deb
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

To also capture container stdout logs (which is where the Log4Shell error appears in Solr), add a localfile block to the agent's `/var/ossec/etc/ossec.conf`:

xml

```xml
<!-- Docker container logs -->
<localfile>
  <log_format>json</log_format>
  <location>/var/lib/docker/containers/*/*-json.log</location>
</localfile>

<!-- Syslog -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/syslog</location>
</localfile>
```

Restart the agent:

bash

```bash
sudo systemctl restart wazuh-agent
```

The Docker host agent should now appear as connected in the Wazuh dashboard within 30 seconds.

---

### Agent on the Internal Target

Once you've configured the internal target VM, the agent install is identical to the Docker host install. Same three commands with your Wazuh manager IP. If it's a Windows VM (if you went with SMB or AD exploitation as your internal target scenario), the install is:

powershell

```powershell
# On Windows internal target — in PowerShell as admin
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi -OutFile wazuh-agent.msi
Start-Process msiexec.exe -Wait -ArgumentList '/i wazuh-agent.msi /quiet WAZUH_MANAGER="192.168.1.50"'
Start-Service WazuhSvc
```

---

### Verification Checklist

After all of this, before running your attack:

bash

```bash
# On Wazuh manager — check all agents are connected
sudo /var/ossec/bin/agent_control -l

# Check Suricata is receiving packets on both interfaces
sudo suricata-stat -l /var/log/suricata/ 2>/dev/null || sudo tail -100 /var/log/suricata/stats.log | grep pkts

# Check Wazuh is ingesting Suricata alerts
sudo grep "suricata" /var/ossec/logs/alerts/alerts.log | head -5
```

You should see two agents listed, Suricata showing non-zero packet counts on both interfaces, and Wazuh alerts flowing. At that point, replay your Log4Shell exploit and you should see Suricata fire the JNDI signature alert appear in the Wazuh dashboard within seconds of the request hitting Solr.

That's your telemetry stack done — the causal graph engine then sits downstream reading from `/var/ossec/logs/alerts/alerts.json`.