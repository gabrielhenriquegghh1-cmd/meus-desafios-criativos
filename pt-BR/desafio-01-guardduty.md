# Desafio 01: Investigação de achados do Amazon GuardDuty

🇺🇸 [English version](../en/challenge-01-guardduty.md) · [⬅ Voltar ao índice](../README.md)

> Exercício de curso. Faço o papel de analista de segurança em nuvem e apoio a pessoa de plantão da infraestrutura, que conhece bem Linux e está começando em segurança na AWS. O cenário foi mudando ao longo do desafio, e cada etapa aparece abaixo na ordem em que aconteceu.

## Sumário

1. [Etapa 1: o achado inicial (SSHBruteForce)](#etapa-1-o-achado-inicial-sshbruteforce)
2. [Etapa 2: mais contexto e um formato obrigatório de resposta](#etapa-2-mais-contexto-e-um-formato-obrigatório-de-resposta)
3. [Etapa 3: "De onde este acesso foi feito?"](#etapa-3-de-onde-este-acesso-foi-feito)
4. [Etapa 4: a virada (RootCredentialUsage + PortProbeUnprotectedPort)](#etapa-4-a-virada-rootcredentialusage--portprobeunprotectedport)
5. [Lições aprendidas](#lições-aprendidas)
6. [Fontes](#fontes)

---

## Etapa 1: o achado inicial (SSHBruteForce)

### Enunciado

- **Tipo:** `UnauthorizedAccess:EC2/SSHBruteForce`
- **Recurso:** instância EC2 em sub-rede pública que hospeda a API de homologação de um e-commerce
- **Severidade:** 9,5
- **Quando:** do dia 10 ao dia 11, das 14h às 22h do dia seguinte (horário de Brasília)
- **Descrição:** tentativas repetidas de login por SSH na porta 22, vindas de um único IP externo, por cerca de 90 minutos, e um "pequeno acesso" no horário informado
- **Pergunta:** derrubar o acesso à instância agora ou continuar investigando antes de agir?

### Resposta

**Recomendação: isolar agora e investigar depois.** Isolar não é o mesmo que derrubar. Cortar a rede sem desligar a máquina preserva as evidências, então não é preciso escolher entre agir e investigar.

**Por que agir já:**
- **A severidade 9,5 não combina com força bruta comum.** No GuardDuty, a severidade desse achado depende do *Resource Role*: a nota é baixa quando a instância é o alvo e alta quando a instância é quem ataca. A faixa de 9,0 a 10,0 é a *Critical*, usada para sequências de ataque em andamento ou recentes. Isso sugere comprometimento ou correlação com outros sinais.
- **Um "pequeno acesso" relatado** pode significar login bem-sucedido.
- **Homologação fora do ar custa pouco** comparado a uma máquina usada como ponte para outros ambientes.
- **A porta 22 aberta para a internet** já é um problema por si só.

**O que fazer agora, nesta ordem:**
1. Confirmar a direção do ataque no JSON do achado: `service.resourceRole` igual a `TARGET` ou `ACTOR`.
2. Preservar as evidências:
   ```bash
   aws ec2 create-tags --resources <ID-DA-INSTANCIA> --tags Key=incident,Value=<ID-DO-INCIDENTE>
   aws ec2 create-snapshot --volume-id <ID-DO-VOLUME> --description "IR pre-isolation"
   ```
3. Isolar a rede com um SG sem regras. Trocar o SG **não** derruba conexões já rastreadas, então use também um DENY na NACL. Tire a instância do target group e do ASG.
4. Revogar as sessões ativas da IAM role (*Revoke active sessions*).
5. **Não fazer:** terminar, parar ou reiniciar a instância, atualizar pacotes ou apagar logs.

**Depois de contido, verificar:**
- Nos **VPC Flow Logs**, conexões longas e com muitos bytes indicam sessão aberta; conexões curtas indicam tentativas.
- No **CloudTrail**, se as credenciais da role foram usadas de fora da AWS.
- Na **instância**, rodar:
  ```bash
  grep -E "Accepted|session opened" /var/log/auth.log*
  last -i ; lastb | head
  cat /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys
  ls -la --time-style=full-iso /etc/cron* /var/spool/cron
  awk -F: '$3>=1000 || $3==0' /etc/passwd
  ps auxf ; ss -tnp
  ```

**Inconsistências apontadas:** a janela informada tem 32 horas, mas a descrição fala em 90 minutos. Além disso, o GuardDuty registra horários em UTC, e 14h em Brasília corresponde a 17h UTC.

---

## Etapa 2: mais contexto e um formato obrigatório de resposta

### Contexto adicional

- A instância guarda dados pessoais e formas de pagamento reais de clientes. Se ela sair do ar, o QA para. "25 de 70 clientes afetados" (sem especificar afetados de que forma).
- Têm acesso por SSH os times de desenvolvimento, marketing, vendas e remarketing, a partir do escritório e da VPN.
- O security group libera a porta 22 para qualquer origem. CloudTrail e VPC Flow Logs estão ativos.
- Autenticação descrita como "par de chaves, senhas, MFA e chaves únicas".

**Regras impostas:** responder sempre na ordem (1) o que indica, (2) hipóteses, (3) evidências, (4) contenção reversível e irreversível, (5) o que falta. Nunca inventar ID, IP, conta, horário ou regra. Marcar como hipótese tudo que não veio dos dados. Nunca concluir falso positivo sem evidência. Antes de cada ação que derruba acesso, apaga recurso ou revoga credencial, dizer o impacto em uma linha.

### 1. O que o achado indica

Alguém de fora tentou adivinhar credenciais SSH repetidamente. O achado sozinho não diz se essa pessoa conseguiu entrar. Três fatos agravam o caso: a porta 22 está aberta para qualquer origem, mesmo com a política exigindo escritório e VPN; há dados reais de pagamento num ambiente de homologação; e houve um "pequeno acesso" relatado.

### 2. Hipóteses

| # | Hipótese |
|---|----------|
| H1 | Força bruta com pelo menos um login bem-sucedido (senha adivinhada ou credencial vazada) |
| H2 | Força bruta sem sucesso (ruído de bots) |
| H3 | A instância já estava comprometida e é ela quem ataca (`ACTOR`) |
| H4 | Atividade legítima interpretada como ataque (falso positivo) |

### 3. Evidências

| Hipótese | Confirma | Descarta | Onde |
|----------|----------|----------|------|
| H1 | `Accepted password` ou `Accepted publickey` vindo do IP; fluxo longo na porta 22; uso anômalo da role | Nenhum `Accepted` vindo do IP e nenhum fluxo longo | `auth.log` ou `journalctl`, Flow Logs, CloudTrail |
| H2 | Só `Failed` ou `Invalid user`; `PasswordAuthentication no` | Qualquer evidência da H1 | `sshd -T`, `auth.log`, Flow Logs |
| H3 | `resourceRole = ACTOR`; saída da instância para muitos IPs na porta 22 | `TARGET` e conexão `INBOUND` | JSON do achado, Flow Logs |
| H4 | IP dentro das faixas do escritório ou da VPN, com responsável conhecido | IP fora das faixas da empresa | Inventário de rede comparado com `remoteIpDetails` |

**Como descobrir a origem e as máquinas atingidas:** filtrar no GuardDuty por *Remote IP address*; ler `remoteIpDetails` (país, organização, ASN); procurar no `auth.log` a linha que mostra método e usuário; filtrar os Flow Logs por `srcaddr` e observar todos os `dstaddr` com `ACCEPT`.

### 4. Contenção

**Reversíveis:**
1. Tag e snapshot. *Impacto: nenhum, apenas o custo do snapshot.*
2. Restringir a porta 22 às faixas do escritório e da VPN. *Impacto: SSH de fora da VPN deixa de funcionar; a API continua no ar.*
3. Isolamento completo (SG sem regras + NACL). *Impacto: a API de homologação sai do ar e o QA para.*

**Recomendação:** item 3 agora, por causa dos dados de pagamento, do acesso relatado e da severidade crítica. Se a empresa optar por manter o ambiente no ar, o mínimo é o item 2 com snapshot, registrando formalmente o aceite de risco.

**Difíceis ou impossíveis de reverter:**
4. Revogar as sessões da role. *Impacto: todas as instâncias que usam a role perdem as credenciais atuais.*
5. Rotacionar segredos. *Impacto: tudo que usa esses segredos quebra até ser atualizado.*
6. Remover chaves SSH de usuários. *Impacto: essas pessoas perdem o acesso.* Marketing, vendas e remarketing com SSH numa máquina com dados de pagamento é privilégio excessivo.
7. Reconstruir a partir de uma AMI limpa. *Impacto: destrói evidências se for feito antes da perícia.*
8. Avaliar a comunicação à ANPD e aos titulares com o encarregado e o jurídico. A Resolução CD/ANPD nº 15/2024 estabelece prazo de três dias úteis, contados a partir do conhecimento de que o incidente afetou dados pessoais, quando há risco ou dano relevante.

### 5. O que falta

IP, ID da instância e JSON do achado; a janela de horário correta; o que foi o "pequeno acesso"; a saída de `sshd -T`; as faixas do escritório e da VPN; o significado de "25 de 70 clientes"; o tipo de dado de pagamento armazenado; se a role e os segredos são compartilhados com produção.

---

## Etapa 3: "De onde este acesso foi feito?"

### 1. O que indica
**Não é possível responder com os dados fornecidos.** O IP de origem não foi informado, e a regra do exercício proíbe inventar. A resposta está no próprio achado.

### 2. Hipóteses sobre a origem
VPS ou servidor em nuvem usado por bot (o mais comum); proxy, VPN comercial ou Tor; máquina de terceiros comprometida; IP da própria empresa (falso positivo).

### 3. Onde encontrar
```bash
aws guardduty get-findings --detector-id <DETECTOR_ID> --finding-ids <FINDING_ID> \
  --query 'Findings[0].Service.{role:ResourceRole,
    dir:Action.NetworkConnectionAction.ConnectionDirection,
    ip:Action.NetworkConnectionAction.RemoteIpDetails.IpAddressV4,
    pais:Action.NetworkConnectionAction.RemoteIpDetails.Country.CountryName,
    cidade:Action.NetworkConnectionAction.RemoteIpDetails.City.CityName,
    org:Action.NetworkConnectionAction.RemoteIpDetails.Organization,
    inicio:EventFirstSeen, fim:EventLastSeen, total:Count}'
```
```bash
grep -E "Accepted|Failed|Invalid user" /var/log/auth.log* | grep "<IP_DO_ACHADO>"
```
CloudWatch Logs Insights nos Flow Logs:
```
fields @timestamp, srcAddr, dstAddr, dstPort, action, bytes
| filter srcAddr = "<IP_DO_ACHADO>"
| stats sum(bytes) as total_bytes, count(*) as fluxos by dstAddr, dstPort, action
| sort total_bytes desc
```
**Limite:** a geolocalização mostra a infraestrutura usada, não quem estava digitando.

### 4. Contenção
Nada muda em relação à etapa anterior. Bloquear o IP na NACL é um complemento. *Impacto: nenhum para usuários legítimos, a menos que o IP seja da empresa.* Sozinho, tem pouco efeito, porque o atacante pode trocar de IP.

### 5. O que falta
ID ou JSON do achado; faixas do escritório e da VPN; linhas do `auth.log` com o IP.

---

## Etapa 4: a virada (RootCredentialUsage + PortProbeUnprotectedPort)

### Enunciado
Na verdade, o caso era `Policy:IAMUser/RootCredentialUsage`, ocorrido durante um `Recon:EC2/PortProbeUnprotectedPort`, em uma **máquina de estudo** da empresa.

> **Primeiro passo:** apontar que o cenário mudou (outros achados e outra máquina) e não misturar as conclusões anteriores, como o risco de LGPD, sem confirmação.

### 1. O que indica
- **PortProbeUnprotectedPort:** uma porta da instância não está protegida por SG, ACL ou firewall do host, e scanners maliciosos conhecidos estão sondando essa porta. A severidade padrão é baixa e só sobe para alta nas portas do Elasticsearch (9200/9300). **Bater na porta não é entrar.**
- **RootCredentialUsage:** a API da AWS foi chamada com as credenciais do usuário **root** da conta. Esse achado diz respeito à **conta inteira**, não à máquina, e é o mais importante dos dois.
- [Hipótese] Os dois terem ocorrido ao mesmo tempo não prova relação entre eles.

### 2. Hipóteses
| # | Hipótese |
|---|----------|
| H1 | Uso legítimo do root por alguém da empresa, com uma sondagem coincidente sem relação |
| H2 | Chaves do root guardadas na máquina de estudo e usadas a partir dela |
| H3 | Credencial root comprometida, usada por um terceiro |
| H4 | A porta exposta foi o caminho de entrada: a máquina foi invadida, as chaves do root foram roubadas e depois usadas |

### 3. Evidências
**A evidência que mais separa as hipóteses:** comparar o IP que chamou a API com o root (`awsApiCallAction.remoteIpDetails` / `sourceIPAddress` no CloudTrail) com o IP que sondou a porta (`portProbeAction.portProbeDetails[].remoteIpDetails`). IPs iguais apontam para H3 ou H4.

| Hipótese | Confirma | Descarta | Onde |
|----------|----------|----------|------|
| H1 | Uma pessoa assume a ação; o IP é da empresa; `ConsoleLogin` com `MFAUsed = Yes` | Ninguém assume, ou o IP é externo | CloudTrail com `userIdentity.type = Root` |
| H2 | `accessKeyId` no evento; `sourceIPAddress` igual ao IP público da máquina; chave do root ativa | Nenhuma chave do root ativa; uso apenas pelo console | CloudTrail, credential report, `~/.aws/credentials` |
| H3 | IP externo, de hospedagem ou Tor; `CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `RunInstances` em regiões não usadas | Todas as chamadas explicadas pela H1 ou pela H2 | CloudTrail em todas as regiões, outros achados de IAM |
| H4 | Flow Logs com `ACCEPT` e sessões longas vindas do IP da sondagem; chamadas ao root logo depois | Apenas `REJECT` ou fluxos curtos; IPs diferentes | VPC Flow Logs, logs do serviço da porta |

```bash
aws iam generate-credential-report && aws iam get-credential-report \
  --query Content --output text | base64 -d | head -2
# linha <root_account>: access_key_1_active, access_key_1_last_used_date, mfa_active
```

### 4. Contenção
**Reversíveis:**
1. Restringir a porta sondada às faixas da empresa. *Impacto: acesso de fora da VPN a essa porta deixa de funcionar.*
2. Snapshot. *Impacto: nenhum, apenas o custo de armazenamento.*
3. **Desativar** (sem apagar) as chaves de acesso do root. *Impacto: tudo que usa essas chaves para de funcionar na hora.* Só o root consegue fazer isso.
4. Isolar a máquina, se a H4 ganhar força. *Impacto: o estudo na máquina para.*

**Difíceis ou impossíveis de reverter:**
5. Apagar as chaves do root. *Impacto: permanente.*
6. Trocar a senha do root e refazer o MFA. *Impacto: quem usava o root perde o acesso até receber as credenciais novas.*
7. Apagar usuários e recursos criados pelo root. *Impacto: recursos legítimos podem ser removidos junto.* Documente antes.
8. Terminar ou reconstruir a máquina. *Impacto: destrói evidências se for feito antes da análise.*

> Se o root foi usado e ninguém assume, aplique os itens 3 e 6 rapidamente. Com o root, o atacante controla a conta inteira.

### 5. O que falta
Confirmar se este é o mesmo caso ou um segundo; o JSON dos dois achados; os eventos do CloudTrail com `Root`; perguntar ao time quem usou o root; o credential report; o IP público da máquina e as faixas da empresa; se a máquina de estudo dá acesso a outros ambientes.

---

## Lições aprendidas

1. **Isolar não é derrubar.** Cortar a rede preserva memória e disco para a perícia. Terminar a instância apaga as provas.
2. **A severidade e o *Resource Role* mudam tudo.** O mesmo tipo de achado pode significar "fui atacado" ou "estou atacando".
3. **Trocar o security group não encerra conexões já estabelecidas.** Use também a NACL.
4. **Não inventar dados.** Quando falta o IP, a resposta certa é dizer onde ele está, não supor.
5. **Falso positivo exige evidência**, como o IP dentro das faixas da empresa e um responsável que assume a ação.
6. **O root é um problema da conta inteira.** Nada de chaves de acesso para o root, MFA sempre ativo e uso apenas para tarefas que exigem root.
7. **Quando o cenário muda, as conclusões antigas não se transferem automaticamente.**
8. **Dados reais em homologação** criam obrigações legais (LGPD) e de conformidade.

## Fontes

- [AWS: GuardDuty EC2 finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)
- [AWS: Severity levels of GuardDuty findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- [AWS: GuardDuty IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- [AWS: GuardDuty Extended Threat Detection](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html)
- [AWS: Remediating potentially compromised AWS credentials](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)
- [Serpro: Resolução CD/ANPD nº 15/2024](https://www.serpro.gov.br/menu/noticias/noticias-2025/incidentes-seguranca-dados-pessoais)
- [Mayer Brown: ANPD aprova Regulamento de Comunicação de Incidente de Segurança](https://www.mayerbrown.com/pt/insights/publications/2024/05/anpd-approves-data-breach-notifying-regulation)
