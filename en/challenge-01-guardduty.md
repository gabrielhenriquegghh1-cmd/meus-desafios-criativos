# Challenge 01: Investigating Amazon GuardDuty findings

🇧🇷 [Versão em português](../pt-BR/desafio-01-guardduty.md) · [⬅ Back to index](../README.md)

> Course exercise. I play a cloud security analyst supporting the on-call infrastructure engineer, who knows Linux well and is new to AWS security. The scenario changed along the way, and each stage is shown below in the order it happened.

## Contents

1. [Stage 1: the initial finding (SSHBruteForce)](#stage-1-the-initial-finding-sshbruteforce)
2. [Stage 2: more context and a mandatory answer format](#stage-2-more-context-and-a-mandatory-answer-format)
3. [Stage 3: "Where did this access come from?"](#stage-3-where-did-this-access-come-from)
4. [Stage 4: the twist (RootCredentialUsage + PortProbeUnprotectedPort)](#stage-4-the-twist-rootcredentialusage--portprobeunprotectedport)
5. [Lessons learned](#lessons-learned)
6. [Sources](#sources)

---

## Stage 1: the initial finding (SSHBruteForce)

### Prompt

- **Type:** `UnauthorizedAccess:EC2/SSHBruteForce`
- **Resource:** EC2 instance in a public subnet hosting an e-commerce staging API
- **Severity:** 9.5
- **When:** from day 10 to day 11, 2 pm to 10 pm the next day (Brasília time, UTC-3)
- **Description:** repeated SSH login attempts on port 22 from a single external IP for about 90 minutes, plus a "small access" during the reported window
- **Question:** cut access to the instance now, or keep investigating before acting?

### Answer

**Recommendation: isolate now, investigate afterwards.** Isolating is not the same as shutting down. Cutting the network without stopping the machine preserves the evidence, so there is no need to choose between acting and investigating.

**Why act now:**
- **A 9.5 severity does not fit an ordinary brute force.** In GuardDuty, the severity of this finding depends on the *Resource Role*: it is low when the instance is the target and high when the instance is the attacker. The 9.0–10.0 range is *Critical*, used for attack sequences that are in progress or recent. That points to a compromise or a correlation with other signals.
- **A reported "small access"** may mean a successful login.
- **Taking staging offline is cheap** compared with a machine being used as a stepping stone into other environments.
- **Port 22 open to the internet** is already a problem on its own.

**What to do now, in this order:**
1. Confirm the direction in the finding JSON: `service.resourceRole` is either `TARGET` or `ACTOR`.
2. Preserve evidence:
   ```bash
   aws ec2 create-tags --resources <INSTANCE-ID> --tags Key=incident,Value=<INCIDENT-ID>
   aws ec2 create-snapshot --volume-id <VOLUME-ID> --description "IR pre-isolation"
   ```
3. Isolate the network with a security group that has no rules. Changing the SG does **not** drop connections that are already tracked, so add a DENY in the NACL as well. Remove the instance from its target group and ASG.
4. Revoke active sessions of the IAM role (*Revoke active sessions*).
5. **Do not:** terminate, stop or reboot the instance, update packages, or delete logs.

**After containment, check:**
- In the **VPC Flow Logs**, long flows with many bytes suggest an open session; short flows suggest attempts.
- In **CloudTrail**, whether the role credentials were used from outside AWS.
- On the **instance**, run:
  ```bash
  grep -E "Accepted|session opened" /var/log/auth.log*
  last -i ; lastb | head
  cat /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys
  ls -la --time-style=full-iso /etc/cron* /var/spool/cron
  awk -F: '$3>=1000 || $3==0' /etc/passwd
  ps auxf ; ss -tnp
  ```

**Inconsistencies flagged:** the reported window is 32 hours long, but the description says 90 minutes. Also, GuardDuty records times in UTC, and 2 pm in Brasília is 5 pm UTC.

---

## Stage 2: more context and a mandatory answer format

### Additional context

- The instance stores real customers' personal data and payment methods. If it goes offline, QA stops. "25 of 70 clients affected" (without saying affected in what way).
- Development, marketing, sales and remarketing teams have SSH access from the office and the VPN.
- The security group allows port 22 from anywhere. CloudTrail and VPC Flow Logs are enabled.
- Authentication was described as "key pair, passwords, MFA and unique keys".

**Rules imposed:** always answer in the order (1) what it indicates, (2) hypotheses, (3) evidence, (4) reversible and irreversible containment, (5) what is missing. Never invent an ID, IP, account, time or rule. Mark as a hypothesis anything that did not come from the given data. Never conclude it is a false positive without evidence. Before any action that cuts access, deletes a resource or revokes a credential, state its impact in one line.

### 1. What the finding indicates

Someone outside repeatedly tried to guess SSH credentials. The finding alone does not say whether they got in. Three facts make the case worse: port 22 is open to everyone even though policy requires office or VPN access; there is real payment data in a staging environment; and a "small access" was reported.

### 2. Hypotheses

| # | Hypothesis |
|---|------------|
| H1 | Brute force with at least one successful login (guessed password or leaked credential) |
| H2 | Unsuccessful brute force (bot noise) |
| H3 | The instance was already compromised and is the one attacking (`ACTOR`) |
| H4 | Legitimate activity flagged as an attack (false positive) |

### 3. Evidence

| Hypothesis | Confirms | Rules out | Where |
|------------|----------|-----------|-------|
| H1 | `Accepted password` or `Accepted publickey` from the IP; long flow on port 22; anomalous role usage | No `Accepted` from the IP and no long flow | `auth.log` or `journalctl`, Flow Logs, CloudTrail |
| H2 | Only `Failed` or `Invalid user`; `PasswordAuthentication no` | Any H1 evidence | `sshd -T`, `auth.log`, Flow Logs |
| H3 | `resourceRole = ACTOR`; outbound traffic from the instance to many IPs on port 22 | `TARGET` and an `INBOUND` connection | Finding JSON, Flow Logs |
| H4 | IP inside the office or VPN ranges, with a known owner | IP outside the company ranges | Network inventory compared with `remoteIpDetails` |

**How to find the origin and the machines reached:** filter GuardDuty by *Remote IP address*; read `remoteIpDetails` (country, organization, ASN); look in `auth.log` for the line showing the method and user; filter Flow Logs by `srcaddr` and look at every `dstaddr` with `ACCEPT`.

### 4. Containment

**Reversible:**
1. Tag and snapshot. *Impact: none, apart from snapshot cost.*
2. Restrict port 22 to the office and VPN ranges. *Impact: SSH from outside the VPN stops working; the API stays up.*
3. Full isolation (SG with no rules + NACL). *Impact: the staging API goes offline and QA stops.*

**Recommendation:** item 3 now, because of the payment data, the reported access and the critical severity. If the business chooses to keep the environment up, the minimum is item 2 plus the snapshot, with the risk acceptance formally recorded.

**Hard or impossible to reverse:**
4. Revoke the role sessions. *Impact: every instance using the role loses its current credentials.*
5. Rotate secrets. *Impact: everything using those secrets breaks until updated.*
6. Remove users' SSH keys. *Impact: those people lose access.* Marketing, sales and remarketing having SSH on a box with payment data is excessive privilege.
7. Rebuild from a clean AMI. *Impact: destroys evidence if done before forensics.*
8. Assess notification to the ANPD (Brazil's data protection authority) and to data subjects, together with the DPO and legal team. ANPD Resolution No. 15/2024 sets a deadline of three business days, counted from when the controller learns the incident affected personal data, when there is relevant risk or harm.

### 5. What is missing

IP, instance ID and finding JSON; the correct time window; what the "small access" was; the output of `sshd -T`; the office and VPN ranges; what "25 of 70 clients" means; what kind of payment data is stored; whether the role and secrets are shared with production.

---

## Stage 3: "Where did this access come from?"

### 1. What it indicates
**It cannot be answered with the data provided.** The source IP was not given, and the exercise rules forbid inventing it. The answer is in the finding itself.

### 2. Hypotheses about the origin
A VPS or cloud server used by a bot (the most common); a proxy, commercial VPN or Tor; a compromised third-party machine; a company IP (false positive).

### 3. Where to find it
```bash
aws guardduty get-findings --detector-id <DETECTOR_ID> --finding-ids <FINDING_ID> \
  --query 'Findings[0].Service.{role:ResourceRole,
    dir:Action.NetworkConnectionAction.ConnectionDirection,
    ip:Action.NetworkConnectionAction.RemoteIpDetails.IpAddressV4,
    country:Action.NetworkConnectionAction.RemoteIpDetails.Country.CountryName,
    city:Action.NetworkConnectionAction.RemoteIpDetails.City.CityName,
    org:Action.NetworkConnectionAction.RemoteIpDetails.Organization,
    first:EventFirstSeen, last:EventLastSeen, total:Count}'
```
```bash
grep -E "Accepted|Failed|Invalid user" /var/log/auth.log* | grep "<FINDING_IP>"
```
CloudWatch Logs Insights on the Flow Logs:
```
fields @timestamp, srcAddr, dstAddr, dstPort, action, bytes
| filter srcAddr = "<FINDING_IP>"
| stats sum(bytes) as total_bytes, count(*) as flows by dstAddr, dstPort, action
| sort total_bytes desc
```
**Limitation:** geolocation shows the infrastructure used, not who was typing.

### 4. Containment
Nothing changes from the previous stage. Blocking the IP in the NACL is an extra measure. *Impact: none for legitimate users, unless the IP belongs to the company.* On its own it does little, because the attacker can switch IPs.

### 5. What is missing
Finding ID or JSON; office and VPN ranges; `auth.log` lines containing the IP.

---

## Stage 4: the twist (RootCredentialUsage + PortProbeUnprotectedPort)

### Prompt
The actual case was `Policy:IAMUser/RootCredentialUsage`, which happened during a `Recon:EC2/PortProbeUnprotectedPort`, on a company **study machine**.

> **First step:** point out that the scenario changed (different findings, different machine) and do not carry over earlier conclusions, such as the LGPD risk, without confirmation.

### 1. What it indicates
- **PortProbeUnprotectedPort:** a port on the instance is not protected by an SG, ACL or host firewall, and known malicious scanners are probing it. Default severity is low; it is only high for the Elasticsearch ports (9200/9300). **Knocking on the door is not getting in.**
- **RootCredentialUsage:** an AWS API call was made with the account's **root** user credentials. This finding concerns the **whole account**, not the machine, and it is the more important of the two.
- [Hypothesis] The two happening at the same time does not prove they are related.

### 2. Hypotheses
| # | Hypothesis |
|---|------------|
| H1 | Legitimate root use by someone in the company, with an unrelated probe at the same time |
| H2 | Root access keys stored on the study machine and used from there |
| H3 | Root credential compromised and used by a third party |
| H4 | The exposed port was the way in: the machine was breached, the root keys were stolen and then used |

### 3. Evidence
**The evidence that best separates the hypotheses:** compare the IP that made the root API call (`awsApiCallAction.remoteIpDetails` / `sourceIPAddress` in CloudTrail) with the IP that probed the port (`portProbeAction.portProbeDetails[].remoteIpDetails`). Matching IPs point to H3 or H4.

| Hypothesis | Confirms | Rules out | Where |
|------------|----------|-----------|-------|
| H1 | Someone owns up to it; the IP is the company's; `ConsoleLogin` with `MFAUsed = Yes` | Nobody owns up, or the IP is external | CloudTrail with `userIdentity.type = Root` |
| H2 | `accessKeyId` in the event; `sourceIPAddress` equals the machine's public IP; active root key | No active root key; console-only use | CloudTrail, credential report, `~/.aws/credentials` |
| H3 | External, hosting or Tor IP; `CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `RunInstances` in unused regions | All calls explained by H1 or H2 | CloudTrail across all regions, other IAM findings |
| H4 | Flow Logs with `ACCEPT` and long sessions from the probing IP; root calls right afterwards | Only `REJECT` or short flows; different IPs | VPC Flow Logs, logs of the service on that port |

```bash
aws iam generate-credential-report && aws iam get-credential-report \
  --query Content --output text | base64 -d | head -2
# <root_account> row: access_key_1_active, access_key_1_last_used_date, mfa_active
```

### 4. Containment
**Reversible:**
1. Restrict the probed port to company ranges. *Impact: access to that port from outside the VPN stops working.*
2. Snapshot. *Impact: none, apart from storage cost.*
3. **Deactivate** (do not delete) root access keys. *Impact: anything using them stops working immediately.* Only the root user can do this.
4. Isolate the machine if H4 gains weight. *Impact: study work on the machine stops.*

**Hard or impossible to reverse:**
5. Delete the root keys. *Impact: permanent.*
6. Change the root password and reset MFA. *Impact: whoever used root loses access until given the new credentials.*
7. Delete users and resources created by root. *Impact: legitimate resources may be removed too.* Document first.
8. Terminate or rebuild the machine. *Impact: destroys evidence if done before analysis.*

> If root was used and nobody owns up to it, apply items 3 and 6 quickly. With root, an attacker controls the whole account.

### 5. What is missing
Confirmation of whether this is the same case or a second one; the JSON of both findings; the CloudTrail events with `Root`; asking the team who used root; the credential report; the machine's public IP and the company ranges; whether the study machine has access to other environments.

---

## Lessons learned

1. **Isolating is not shutting down.** Cutting the network keeps memory and disk available for forensics. Terminating the instance erases the evidence.
2. **Severity and *Resource Role* change everything.** The same finding type can mean "I am being attacked" or "I am the attacker".
3. **Changing the security group does not end established connections.** Use the NACL too.
4. **Do not invent data.** When the IP is missing, the right answer is to say where to find it, not to guess.
5. **A false positive needs evidence**, such as an IP inside company ranges and an owner who confirms the activity.
6. **Root is an account-wide problem.** No access keys for root, MFA always on, and use only for tasks that require root.
7. **When the scenario changes, earlier conclusions do not automatically carry over.**
8. **Real data in staging** creates legal (LGPD) and compliance obligations.

## Sources

- [AWS: GuardDuty EC2 finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)
- [AWS: Severity levels of GuardDuty findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- [AWS: GuardDuty IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- [AWS: GuardDuty Extended Threat Detection](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html)
- [AWS: Remediating potentially compromised AWS credentials](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)
- [Serpro: ANPD Resolution No. 15/2024 (Portuguese)](https://www.serpro.gov.br/menu/noticias/noticias-2025/incidentes-seguranca-dados-pessoais)
- [Mayer Brown: ANPD approves data breach notification regulation](https://www.mayerbrown.com/pt/insights/publications/2024/05/anpd-approves-data-breach-notifying-regulation)
