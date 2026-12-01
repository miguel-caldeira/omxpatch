---
title: "OMXPatch — Manual de Administração"
subtitle: "Instalação, configuração, operação e segurança"
---

# 1. Visão geral e arquitetura

O OMXPatch é composto por um **centro de comando** (servidor web Flask/Python com *worker*) e por **agentes** leves instalados nos ativos. É a ferramenta irmã do OMXVuln, OMXGRC e OMXAware e usa a mesma base tecnológica e modo de trabalho.

```
  Navegador ──TLS 4434──►┌────────────────────────────┐◄──TLS 4444── Agentes (Windows/Linux/macOS)
  (utilizadores, API)    │  Centro de comando          │   (pull: puxam tarefas, certificado fixado)
                         │  · consola de gestão        │
                         │  · API de agentes           │◄── OMXVuln (ativos e vulnerabilidades)
                         │  · worker (correlação,      │──► OMXGRC (métricas, evidências)
                         │    campanhas, descargas,    │──► SIEM / ITSM / EDR / Cloud
                         │    simulações, cópias)      │
                         └────────────┬───────────────┘
                                      │ base de dados (SQLite por omissão, PostgreSQL)
                                      │ repositório de patches · certificados · cópias
```

**Princípios de desenho**

- **Agente leve, inteligência no servidor.** O agente só recolhe telemetria de leitura (inventário, atualizações instaláveis e o contexto do ativo) e executa as ordens aprovadas. A correlação, a simulação de exposição e a priorização correm no servidor.
- **Modelo *pull*.** Os agentes só fazem ligações de saída para a porta 4444; não há portas abertas nos ativos.
- **Nada muda sem OK.** Todas as alterações passam por simulação e aprovação explícita (e, opcionalmente, por uma *change* no ITSM).
- **Multi-organização.** Cada agente reporta a uma única organização; os dados são isolados por organização.
- **Sem dependências no agente.** O agente só usa a biblioteca padrão do Python (3.8 a 3.13 testados) e não depende do Ansible.

**Portas**

| Porta | Sentido | Utilização | Certificado |
|---|---|---|---|
| **4434/tcp** | utilizadores → centro | Consola de gestão e API REST (`/api/v1`) | `omxpatch.oramix.local` (autoassinado, 2 anos) |
| **4444/tcp** | agentes → centro | API de agentes (`/agent/v1`) | `omxpatchcli.oramix.local` (autoassinado, 2 anos) |

Cada porta só serve o seu perfil: a 4434 não responde a `/agent/…` e a 4444 só responde a `/agent/…` e `/healthz`.

# 2. Requisitos

| Componente | Requisito |
|---|---|
| Servidor | Ubuntu Server 24.04/26.04 (ou Debian), **ou** Windows Server 2019/2022/2025, Windows 10/11, **ou** Windows Server 2012 R2 (pacote próprio) |
| Python | 3.9 ou superior (instalado pelo instalador se faltar) |
| CPU/RAM | 2 vCPU / 4 GB para dezenas de agentes; veja o dimensionamento no capítulo 12 |
| Disco | O repositório de patches e a base de dados crescem: reserve ≥ 20 GB |
| Rede | 4434 e 4444 acessíveis; o servidor acede à Internet (ou ao seu espelho) para inteligência e descarga de atualizações |
| Agentes | Windows 7+/Server 2012 R2+, Linux (apt/dnf/yum/zypper), macOS; Python 3.8+ (o script de instalação instala-o se faltar) |

# 3. Instalação do centro de comando

Descarregue os pacotes em *Releases* do repositório GitHub e **verifique o `SHA256SUMS`**.

## 3.1 Ubuntu / Debian

```bash
tar xzf omxpatch-ubuntu-<versão>.tar.gz && cd omxpatch-ubuntu-<versão>
sudo ./install.sh --hostname omxpatch.empresa.pt --agent-hostname omxpatchcli.empresa.pt --server-ip 10.0.0.5
```

O instalador: instala Python/venv/pip (via apt, ou dos `.deb` incluídos se não houver rede), cria o utilizador `omxpatch`, instala a aplicação em `/opt/omxpatch`, a configuração em `/etc/omxpatch/omxpatch.toml` e os dados em `/var/lib/omxpatch`, gera os **dois certificados**, cria os serviços systemd **`omxpatch`** (web) e **`omxpatch-worker`** (ambos com `Restart=always`), abre 4434/4444 no `ufw` e mostra a **palavra-passe inicial**.

Opções: `--no-ansible` (por omissão o Ansible é instalado: ansible-core, WinRM e as coleções, para o modo sem agente e o motor Ansible), `--no-firewall`, `--port`, `--agent-port`, `--no-apt`, `--no-service`. Para atualizar, extraia a nova versão e execute `./install.sh` outra vez (dados e configuração mantidos). Remover: `sudo /opt/omxpatch/uninstall.sh [--purge]`. Registo: `/var/log/omxpatch-install.log`.

## 3.2 Windows Server / Windows 10/11

Extraia `omxpatch-windows-<versão>.zip` e execute `Instalar.cmd` (pede elevação) ou, numa PowerShell de administrador:

```powershell
.\Install-OMXPatch.ps1 -Hostname omxpatch.empresa.pt -AgentHostname omxpatchcli.empresa.pt -ServerIp 10.0.0.5
```

Instala o Python se faltar (do `python-installer.exe` do pacote ou de python.org), a aplicação em `C:\OMXPatch`, a configuração e os dados em `C:\ProgramData\OMXPatch`, duas **tarefas agendadas SYSTEM** (`OMXPatch` e `OMXPatch-Worker`, com ciclo de reinício), regras de firewall para 4434/4444 e mostra a palavra-passe inicial. Registo: `%TEMP%\omxpatch-install.log`.

## 3.3 Windows Server 2012 R2

Use o pacote **`omxpatch-windows2012r2-<versão>.zip`**: instala o Python 3.11 (o 3.12 já não suporta o 2012 R2), faz verificações prévias (Windows de 64 bits, PowerShell 4+, .NET 4.5+, atualização **KB2999226**), ativa TLS 1.2 no .NET e usa dependências compatíveis. Se faltar a KB2999226 coloque o `.msu` em `prereq\`. O 2012 R2 está fora do suporte da Microsoft: isole-o e valide primeiro num laboratório.

## 3.4 Primeiro acesso

1. Aceda a `https://<hostname>:4434/`. O navegador avisa do certificado autoassinado — confirme a impressão digital (`omxpatch tls info`).
2. Entre com o super-administrador mostrado no fim da instalação (também em `omxpatch initial-password`) e **altere a palavra-passe**.
3. Em **Tenants** crie o tenant (organização) do cliente. Em **Utilizadores** crie os administradores e operadores. Em **Agentes** gere os scripts de instalação.

Se perder o acesso: `omxpatch reset-admin --email <e-mail> [--reset-mfa]`.

# 4. Tenants, utilizadores e acesso

![Utilizadores](img/utilizadores.png)

- **Tenants** (super-administrador): nome, país, tipo de entidade NIS2, responsável de segurança, **licença** (data de expiração) e utilizadores. Licença: válida até ao fim do dia de expiração; nos últimos 30 dias há aviso; segue-se um **período de tolerância** (15 dias) e depois a organização fica **suspensa** (as ferramentas deixam de aceitar agentes). Configurável em `LICENSE_WARN_DAYS`/`LICENSE_GRACE_DAYS`.
- **Organização** (administrador): SLA por categoria de risco (1/7/30/90/180 dias por omissão), e-mails de notificação, *webhook*, **exigir MFA**, modo autónomo e **identidade visual** (logótipo e cores por organização).
- **Utilizadores:** perfis *Administrador*, *Operador* e *Auditor*. Em cada utilizador pode desativar, repor a palavra-passe e o MFA. O super-administrador inicial (`admin@omxpatch.local`) é protegido.
- **MFA (TOTP)** com códigos de recuperação; quando a organização o exige, é obrigatório na primeira sessão.
- **Tokens de API** por utilizador (validade configurável), com o perfil e a organização do utilizador.
- **Auditoria:** *Organização → Auditoria* (administrador e auditor) regista inícios de sessão, alterações, aprovações, execuções, importações, cópias, reinícios… com utilizador e IP; pode ser enviada por **syslog** para o SIEM.

**Segurança de acesso:** CSRF em todos os formulários, cookies *HttpOnly/SameSite/Secure*, política CSP sem *scripts* nem estilos inline, bloqueio após falhas (5 por omissão, 15 min), palavra-passe mínima de 12 caracteres, sessão de 8 h.

# 5. Agentes

![Agentes](img/agentes.png)

## 5.1 Instalação automática

Em **Agentes** escolha o sistema operativo (Windows, Linux, macOS), o anel inicial e a validade do token, e descarregue o **script de auto-instalação** — contém um **token de registo** da organização: trate-o como credencial. O script instala o Python se faltar, descarrega o agente por TLS **com a impressão digital do certificado fixada**, verifica o SHA-256 do pacote, regista o equipamento **apenas nessa organização** e instala o serviço (systemd, tarefa agendada SYSTEM ou LaunchDaemon). Um equipamento já registado noutra organização é recusado.

Também pode gerar **tokens de registo** (com limite de utilizações e validade), revogar tokens, revogar ou eliminar agentes (liberta o equipamento para outra organização) e ver versão, último contacto e estado online/offline.

## 5.2 Confiança: impressão digital, só por IP e rotação

Os agentes **não precisam de DNS, ficheiro hosts nem CA**: confiam na **impressão digital** (SHA-256, ou o *thumbprint* SHA-1 do Windows) do certificado da porta 4444, mostrada na página *Agentes*.

- **Endereçamento só por IP:** defina `AGENT_ADDRESS_MODE=ip` e `AGENT_SERVER_IP=<IP>`. Os scripts passam a usar `https://<IP>:4444` e não alteram o ficheiro hosts. Por IP sem impressão digital o agente **recusa** ligar. `AGENT_SERVER_URLS` publica endereços alternativos (*failover*) aos agentes.
- **O certificado dos agentes não é regenerado** quando o IP do servidor muda (para o thumbprint se manter).
- **Rotação sem corte:** quando faltam menos de 60 dias para expirar, o worker prepara o certificado seguinte e a consola publica os **dois** thumbprints; os agentes só os adotam se contiverem o que acabaram de validar. Passados 7 dias, o novo substitui o atual no arranque seguinte. Um agente offline durante todo o período tem de ser reinstalado.

## 5.3 Segurança do protocolo

- **Tarefas assinadas (Ed25519):** cada tarefa leva `iat` e assinatura ligadas ao agente. O agente — que verifica em Python puro, sem dependências — **recusa** tarefas alteradas, de outro agente, sem assinatura ou com mais de 1 h. A chave pública é fixada no registo e só se substitui por uma lista que contenha uma já conhecida. Gestão: `omxpatch signing show|rotate`. A chave privada está em `<dados>/signing/task.key`. (Protege contra alterações na base de dados ou num proxy; não contra quem controle o servidor inteiro.)
- **Atualização automática do agente** (`AGENT_AUTO_UPDATE`, ligada): o agente só atualiza com o pacote **assinado** pela consola, confere SHA-256 e assinatura, corre o `selftest` do código novo e só então troca a pasta (a anterior fica em `omxpatch_agent.prev`, com reversão) e reinicia-se. Nunca atualiza instalações em `site-packages` ou sem assinatura.
- **Limitação de pedidos:** registo/pacote por IP (`RATE_ENROLL_PER_MIN`), bloqueio de 30 s após `RATE_AUTH_FAIL_PER_MIN` tokens/chaves inválidos por IP e `RATE_AGENT_PER_MIN` por agente.
- **Chaves de agente** guardadas só como *hash* no servidor; revogáveis.

## 5.4 Python do sistema e funcionamento sem Ansible

O agente faz tudo sozinho em Python e usa o que o sistema tiver: **3.8 a 3.13 testados**, 3.7 apenas por análise estática. Os scripts de instalação escolhem o Python conforme o SO (Windows anterior ao 10 / Server 2012 R2: 3.8.10). O comando **`python -m omxpatch_agent selftest`** valida cada capacidade no equipamento e o interpretador (versão, OpenSSL, nível `ok`/`legacy`) é reportado à consola. O **Ansible** é opcional e serve o modo **sem agente** (ativos com ligação SSH/WinRM).

## 5.5 O que o agente recolhe

| Informação | Frequência | Notas |
|---|---|---|
| Inventário (software, portas, SO, KB instalados, reinício pendente, servidores web, capacidades) | no registo e a cada 24 h | |
| **Contexto do ativo** (processos, escutas e âmbito, serviços, firewall, administradores, SSH/RDP/SMB/UAC, SELinux/Defender) | com o inventário | Só leitura; prioridade baixa; ~25 ms em Linux |
| **Atualizações instaláveis** | a cada 6 h e a pedido | Só leitura; reenvio garantido até a consola confirmar |
| Execução de tarefas aprovadas | quando existem | patches, boas práticas, controlos, validação, simulações |

**Faz:** só ligações de saída, TLS, ordens assinadas e aprovadas. **Não faz:** não abre portas, não executa nada sem tarefa assinada, não envia conteúdo de ficheiros, palavras-passe nem chaves.

# 6. Integrações

![Integrações](img/integracoes.png)

Em **Integrações** (administrador) configure cada ligação por organização: URL, utilizador, segredos (cifrados), opções, verificação de TLS e ativação; use **Testar** e **Sincronizar**. Os destinos são validados contra SSRF (loopback e *link-local* bloqueados).

## 6.1 OMXVuln (origem de ativos e vulnerabilidades)

Configure o URL e o token de API (com `tenant_id` apenas para super-administradores). **Integrações → OMXVuln → Importar ativos e vulnerabilidades** importa:

- **ativos** (`/api/v1/assets`, ou `/targets`; opção `assets_path`): nome, IP, FQDN, SO, criticidade, etiquetas, responsável, software. Ativos já geridos por agente só são **completados**, nunca sobrescritos;
- **vulnerabilidades** (`/api/v1/findings`): CVE, componente, versão instalada e corrigida, KEV/EPSS (opção `min_severity`).

**Simule primeiro:** mostra o que seria criado e atualizado sem gravar nada; só importa com «OK». O worker repete a importação de `OMXVULN_SYNC_MINUTES` em `OMXVULN_SYNC_MINUTES` (ativos incluídos, salvo `sync_assets=false`). Após validar uma remediação, o estado volta ao OMXVuln (remediada) e é pedido novo *scan*. *Nota:* o mapeamento de campos foi feito sem acesso ao código do OMXVuln; valide com a simulação numa instância real.

## 6.2 OMXGRC

O OMXPatch **envia** métricas dos cinco referenciais e uma evidência por remediação validada; o OMXGRC pode **consultar** `GET /api/v1/grc/controls` e `/api/v1/grc/evidence`. Os caminhos são configuráveis (`evidence_path`, `metrics_path`).

## 6.3 SIEM, EDR, cloud, firewalls e descoberta

Catálogo completo na *Referência* (`REFERENCIA.md`, secção Integrações): Microsoft Sentinel, Splunk, QRadar (syslog), Elastic; Defender XDR, CrowdStrike, SentinelOne; Tenable, Qualys, Rapid7, Wiz, Prisma; Check Point, Palo Alto, Fortinet, Zscaler; Entra ID, VMware, Azure, GCP, Kubernetes; ServiceNow, Jira, Freshservice. Os sinais também entram por **webhook/ficheiro** (`/api/v1/signals`). Os conectores de terceiros foram escritos segundo a documentação pública e testados com respostas simuladas, **não** contra instâncias reais: valide-os no seu ambiente.

## 6.4 ITSM e governação de mudanças (desativada por omissão)

Por omissão, **todo o ciclo de aprovação é feito diretamente pela solução** (simular → OK → executar). Para exigir uma **change** no ITSM:

1. Configure a integração **ServiceNow**, **Jira** ou **Freshservice**.
2. Ponha a opção **`change_management` = `true`** (a predefinição é `false`).
3. A partir daí, cada **plano** (e cada **controlo**) passa a ter *Pedir change no ITSM*: a solução cria a change com as ações simuladas, a **execução fica bloqueada** até o ITSM aprovar (ServiceNow: `approval = approved` e estado *Scheduled/Implement*, configurável em `approved_states`; Jira: `approved_statuses`/`rejected_statuses`; Freshservice: `approved_status_ids`) e, no fim, o resultado é escrito na change. O OK na solução continua a ser exigido.
4. **Fail-closed:** uma falha de comunicação ou uma rejeição **nunca** aprovam; uma change rejeitada é final.

Estados e campos testados só com respostas simuladas: valide numa instância de teste antes de ativar.

# 7. Configuração

## 7.1 Ficheiros e precedência

Ordem de precedência (maior para menor): **variável de ambiente** `OMXPATCH_<NOME>` › **`omxpatch.overrides.toml`** (alterações feitas na consola, em `<dados>`) › **`omxpatch.toml`** (`/etc/omxpatch/` ou `C:\ProgramData\OMXPatch\`) › omissão. A lista completa de parâmetros está em `REFERENCIA.md`.

Exemplo mínimo de `omxpatch.toml`:

```toml
data_dir = "/var/lib/omxpatch"

[server]
tls_enabled = true
tls_hostname = "omxpatch.empresa.pt"
port = 4434
session_cookie_secure = true
embedded_worker = false

[agents]
tls_hostname = "omxpatchcli.empresa.pt"
port = 4444
server_ip = "10.0.0.5"
address_mode = "ip"          # os agentes usam só o IP + impressão digital

[database]
url = "postgresql+psycopg://omxpatch:***@db/omxpatch"
```

## 7.2 Alterar a configuração pela consola

![Configuração](img/configuracao.png)

*Sistema → Configuração e reinício* (super-administrador) altera os parâmetros operacionais em **dois passos**: *Pré-visualizar* (mostra as diferenças e o que exige reinício) e, com a caixa **OK**, *Gravar*. Há validação cruzada (nunca grava uma combinação que não arranca), cópia de segurança de cada gravação e **Repor versão anterior**. As alterações ficam em `omxpatch.overrides.toml`; um ficheiro inválido é ignorado no arranque. Cada parâmetro indica se se aplica **de imediato** ou **após reiniciar**.

## 7.3 Reiniciar o serviço

O botão **Reiniciar** valida primeiro que a configuração arrancaria e recusa se não. Com supervisor (systemd; ciclo dos serviços Windows do instalador) o processo termina e é arrancado de novo; sem supervisor relança-se a si próprio. O worker separado termina no ciclo seguinte. Os agentes voltam a ligar-se sozinhos.

## 7.4 Parâmetros que mais vai usar

| Parâmetro | Para quê |
|---|---|
| `AGENT_HEARTBEAT_SECONDS` | Intervalo de contacto dos agentes (mais alto = menos carga). |
| `AGENT_OFFLINE_MINUTES` | Quando um agente passa a offline (≥ 2× o intervalo). |
| `AGENT_ADDRESS_MODE`, `AGENT_SERVER_IP`, `AGENT_SERVER_URLS` | Endereçamento dos agentes por IP + impressão digital e *failover*. |
| `UPDATES_SCAN_HOURS`, `UPDATES_AUTO_DOWNLOAD`, `UPDATES_MAX_DOWNLOAD_MB` | Descoberta e descarga proativa de atualizações. |
| `IMPACT_COST_*`, `IMPACT_OUTAGE_HOURS`, `IMPACT_CURRENCY` | Pressupostos da perda esperada. |
| `THREADS`, `EMBEDDED_WORKER` | Desempenho (capítulo 12). |
| `BACKUP_*`, `AUDIT_RETENTION_DAYS`, `TASK_RETENTION_DAYS` | Cópias e retenção. |
| `RATE_*` | Limitação de pedidos. |
| `TLS_MIN_VERSION` | `1.2` (omissão) ou `1.3`. |
| `DATABASE_URL` | Base de dados (SQLite por omissão; PostgreSQL recomendado em escala). |

# 8. Ativos, anéis, janelas e campanhas (administração)

Defina o **anel** de cada ativo (0 laboratório … 4 produção global), os **critérios de promoção** (sucesso ≥ 95 %, crashes ≤ 1 %, experiência ≥ 80, ≥ 1 equipamento, 24 h de observação — por omissão, em `RING_*`) e as **janelas de manutenção**. As campanhas distribuem um patch aprovado por anéis e só avançam se o anel anterior cumprir os critérios. Para ativos sem agente (Ansible): defina `ansible_user`, porta e `connection = ansible` e use o inventário gerado; os *playbooks* (19 ficheiros `.yml`) estão na pasta `ansible/`.

# 9. Descoberta de atualizações e repositório de patches

O agente envia a descoberta (apt, dnf/yum, zypper, Windows Update/WSUS, winget, Chocolatey, softwareupdate, brew); o servidor guarda-a, associa-a às exposições e **descarrega proativamente** os ficheiros com URL e SHA-256 anunciado para `<dados>/packages/<organização>/`.

**Política de descarga (segura por desenho):**

- Só descarrega com **SHA-256 anunciado** pela origem (`UPDATES_ALLOW_UNHASHED=false`); o hash é verificado **antes** de gravar — um ficheiro adulterado é rejeitado e nada fica no disco.
- Os endereços vêm de agentes (dados não confiáveis): cada ligação e **cada redirecionamento** é validado contra SSRF; há limite de tamanho (`UPDATES_MAX_DOWNLOAD_MB`, 1024 por omissão) e verificação de espaço em disco.
- `http` só é aceite com SHA-256 (os repositórios apt usam `http`; o hash do índice assinado garante a integridade).
- Falhas repetem com espera crescente (máximo 3 tentativas).

**Limites:** só apt (`.deb`) e winget (MSI/EXE do manifesto) têm descarga fiável; Windows Update só se o WUA expuser o URL; dnf/zypper/macOS não trazem hash verificável e usam o gestor do SO. O `apt-get install ./ficheiro.deb` resolve dependências nos repositórios do SO: **não** é um espelho offline completo.

# 10. Linha de base e boas práticas

As **boas práticas** (TLS 1.2/1.3, HSTS, versão, cabeçalhos em nginx/Apache/IIS; SSH; SMBv1/NLA) aplicam-se sempre por plano com simulação e OK, cópia de segurança, teste, verificação e reversão automática. A **linha de base** regista as remediações bem-sucedidas e exporta para as pipelines de imagens (Ansible, shell, Packer, JSON). Veja o *Manual de Utilização*.

# 11. Isolamento de ativos

O isolamento (controlo `isolate_host`) exige **aprovação** e um agente instalado. O agente mantém só a consola acessível (nftables/iptables, Windows Firewall com política *Block*, pf), testa a consola depois de isolar e **desfaz sozinho** se a perder, tem validade (padrão 2 h, máximo 24 h) e repõe o estado anterior. Mantenha sempre um **plano B** (acesso à consola do hipervisor) ao testar. Com a gestão de changes ativa, o controlo exige a change aprovada.

# 12. Capacidade, desempenho e escalabilidade

![Capacidade e carga](img/capacidade.png)

*Sistema → Capacidade e carga* (super-administrador; também `omxpatch capacity`) mostra a máquina (CPU, memória, disco, base de dados), os agentes online, a fila de tarefas e a latência por grupo de rotas, estima a capacidade e dá **recomendações**.

- **Modelo:** contactos/s previstos (agentes ÷ intervalo, ×3 em pico) contra a capacidade medida (com 40 % de folga) ou, sem teste, uma estimativa conservadora. Indica o máximo de agentes ao intervalo atual.
- **Teste de carga** (com «OK»): cria agentes simulados `loadtest-N` que contactam a pilha real (autenticação + base de dados) e remove-os no fim. Mede **um processo web, sem rede nem TLS**: é um limite superior; confirme com um piloto real. Numa medição de referência: ~174 pedidos/s com 30 agentes em SQLite.
- **Escalar:** aumente `AGENT_HEARTBEAT_SECONDS`; passe a **PostgreSQL** acima de ~300 agentes ou quando a auditoria crescer; execute o *worker* como serviço separado (`EMBEDDED_WORKER=false`) com muitos agentes; ajuste `THREADS` (2–4× o n.º de CPU).

# 13. Cópias de segurança, restauro, retenção e atualização

- **Cópia:** `omxpatch backup [list]` e **cópia diária automática** (`BACKUP_ENABLED`, `BACKUP_HOURS`, `BACKUP_KEEP`). Inclui a base de dados (SQLite pela API de *backup* online; PostgreSQL com `pg_dump` se existir) e os ficheiros que não se recriam (chave de sessão, certificados e chaves TLS, chave de assinatura, alterações de configuração) num `.tar.gz` com permissões 600 em `<dados>/backups`. **Contém segredos (chaves privadas):** guarde-o cifrado e fora do servidor. A página *Capacidade e carga* mostra as cópias e deixa criar uma.
- **Restauro** (serviço parado): `omxpatch restore <ficheiro> --force`. A base atual fica guardada como `*.before-restore-…`. O restauro recusa nomes fora do diretório de dados.
- **Retenção:** `AUDIT_RETENTION_DAYS` e `TASK_RETENTION_DAYS` (0 = guardar sempre) apagam auditoria e tarefas concluídas antigas. Verifique obrigações legais antes de reduzir.
- **Migrações versionadas:** `omxpatch db status|upgrade`. Cada migração corre uma vez, em transação (inclui DDL em SQLite), com cópia prévia da base; se uma falhar é revertida e o arranque pára. Não há reversão automática de migrações.
- **Atualizar a versão:** faça uma cópia, extraia o novo pacote e volte a executar o instalador (dados e configuração mantidos; as migrações correm no arranque).

# 14. Segurança

| Tema | Como está tratado |
|---|---|
| Transporte | TLS ≥ 1.2 (1.3 opcional) nas duas portas; certificados autoassinados geridos ou próprios (`TLS_CERT`/`TLS_KEY`); agentes com impressão digital fixada |
| Autenticação | Palavra-passe forte, MFA TOTP, bloqueio por falhas, tokens de API, sessão limitada |
| Autorização | Perfis administrador/operador/auditor/super-administrador; isolamento por organização |
| Integridade | Tarefas e pacote do agente **assinados**; patches com SHA-256; descargas verificadas |
| Aplicação | CSRF, CSP sem inline, cabeçalhos de segurança, SSRF validado nas integrações e descargas, limite de pedidos |
| Dados | Segredos das integrações cifrados (Fernet); chaves de agente só como *hash*; cópias com 600 |
| Auditoria | Registo de ações com utilizador e IP; envio por syslog |
| Alterações | Simulação + OK; reversão automática; ITSM opcional |

**Recomendações:** `session_cookie_secure = true`; certificados da organização no lugar dos autoassinados se tiver CA; PostgreSQL com TLS; acesso à 4434 só às redes de administração; cópias cifradas fora do servidor; rever `RATE_*`; ativar **MFA obrigatório** na organização.

**Pontos conhecidos a ter em conta:** a limitação de pedidos é em memória, por processo; a chave de assinatura não protege contra quem controle o servidor inteiro; os conectores de terceiros e o ITSM foram testados com respostas simuladas.

# 15. Operação e resolução de problemas

Reinstalar um agente reutiliza a mesma entrada (chave nova, histórico mantido). As entradas revogadas antigas eliminam-se uma a uma ou todas de uma vez com **Eliminar revogados**.

## Operação remota e registos dos agentes
Em **Agentes → Detalhe** (um agente) o administrador pode, a partir da consola:
- **Ativar/desativar a depuração completa** (validade em minutos; desliga-se sozinha). Em depuração o agente regista também os pedidos à consola, os comandos executados e os tempos de cada contacto, e envia-os como registos de «depuração».
- **Reiniciar** o agente e **atualizá-lo** para a versão publicada pela consola (pacote assinado, autoteste e reversão automática).
- **Pedir o envio imediato dos registos**; consultar, filtrar (tipo, nível, texto) e **exportar (CSV)** os registos de *operação*, *auditoria* e *depuração*. As ações feitas na consola ficam registadas com o utilizador que as pediu. Segredos (chaves, tokens, palavras-passe) são removidos antes de saírem do equipamento.

Os comandos são tarefas assinadas que o agente recolhe no **contacto seguinte**: o agente contacta a consola de **5 em 5 minutos** (`AGENT_HEARTBEAT_SECONDS`). A depuração é declarativa: mantém-se mesmo se o agente reiniciar, até expirar.

**Sem consola, o agente desliga-se.** Se não conseguir falar com a consola durante **2 horas** (`AGENT_GIVEUP_MINUTES`; 0 = nunca) o agente regista o facto, desativa o serviço e termina, poupando recursos (entretanto tenta com intervalos crescentes de 1, 2 e 5 min). Os eventos ficam guardados localmente (limite de 2 MB) e seguem quando houver contacto. Para o reativar depois de resolver a ligação: `sudo systemctl enable --now omxpatch-agent` (Linux), `sudo launchctl load -w /Library/LaunchDaemons/pt.oramix.omxpatch.agent.plist` (macOS) ou, em PowerShell administrador, `schtasks /Change /TN OMXPatchAgent /ENABLE` e `schtasks /Run /TN OMXPatchAgent` (Windows). O agente mostra-se como *offline* na consola até voltar.

**Todos os parâmetros são configuráveis em Sistema → Configuração (grupo Agentes):** intervalo de contacto, tempo até desligar, validade por defeito da depuração, envio de registos (ligar/desligar), nível mínimo dos registos de operação, eventos por envio e retenção dos registos (dias). Aplicam-se de imediato; os agentes adotam-nos no contacto seguinte.


**A lista de «Atualizações disponíveis» está vazia.** Abra **Atualizações → Diagnóstico por agente**: cada agente mostra o veredicto (agente anterior à 1.10 sem descoberta, sem contacto, sem descoberta recebida, origem com erro, ou sem atualizações pendentes). No próprio equipamento corra `omxpatch-agent updates` (mostra o resultado por origem: apt, dnf, WUA, softwareupdate…) e `omxpatch-agent updates --send` para o enviar à consola. A descoberta de `apt`/`dnf` precisa de o agente correr como root/SYSTEM.


## 15.1 Serviços e registos

| | Linux | Windows |
|---|---|---|
| Web | `systemctl status omxpatch` | tarefa agendada `OMXPatch` |
| Worker | `systemctl status omxpatch-worker` | tarefa agendada `OMXPatch-Worker` |
| Registos | `journalctl -u omxpatch -u omxpatch-worker`, `<dados>/logs/` | `<dados>\logs\` |
| Agente | `systemctl status omxpatch-agent`; config `/etc/omxpatch-agent/agent.json` | tarefa `OMXPatchAgent`; config `C:\ProgramData\OMXPatchAgent\agent.json` |

Verificações rápidas: `omxpatch check` (ficheiro de configuração, base de dados, Ansible, inteligência e integrações configuradas), `omxpatch tls info` (certificados), `omxpatch db status` (migrações), `omxpatch capacity` (estado), `python -m omxpatch_agent selftest` (no ativo), `…/healthz` (saúde, porta 4444).

## 15.2 Problemas frequentes

| Sintoma | Causa provável e solução |
|---|---|
| Agente não regista | Token expirado/esgotado; equipamento já noutra organização (elimine o agente lá); impressão digital errada (`--pin-sha256`); relógio muito desfasado. |
| Agente «recusa» ligar por IP | Falta a impressão digital: ligação por IP exige `--pin-sha256` ou um CA. |
| Agentes perderam a ligação depois de mudar o certificado | Foi substituído um certificado próprio sem publicar o novo thumbprint; reinstale ou use a rotação gerida. |
| «Tarefa recusada: assinatura fora de prazo» | Relógio do ativo desfasado mais de 10 min (ou tarefa com > 1 h). Sincronize o relógio (NTP). |
| Descargas «falhadas» | Hash não confere, limite de tamanho, endereço bloqueado (SSRF), sem rede do servidor à origem. Veja o detalhe em *Atualizações*. |
| «Sem contexto» nas simulações | O agente não enviou o contexto (24 h) — pedir inventário; ou agente antigo (atualize). |
| Consola lenta / agentes a expirar | Veja *Capacidade e carga*; aumente o intervalo, passe a PostgreSQL, separe o worker. |
| Reinício recusado | A configuração não arrancaria (mensagem indica o motivo); corrija ou use **Repor versão anterior**. |
| Plano bloqueado pelo ITSM | `change_management` ativo: peça a change e aguarde a aprovação; ITSM inacessível mantém o bloqueio. |
| macOS lento no `selftest` | O inventário usa `system_profiler` (1–2 min). Normal. |

# 16. Validar o agente em Windows e macOS

O comando **`python -m omxpatch_agent validate`** valida o agente num sistema real e gera um relatório (`.md` e `.json`, com o nome do equipamento e IP ocultados):

- **`--level read`** (omissão): só leitura — seguro em qualquer equipamento;
- **`--level lab --yes-lab`**: + alterações reversíveis (regra de firewall de teste; endurecimento aplicado e revertido) — só em VM de laboratório;
- **`--with-isolation --server https://IP:4444 --pin …`**: testa o isolamento real e a ligação por IP + impressão digital.

O **kit de validação** (`omxpatch-validation-kit-<versão>.zip`) traz o agente, `validate-windows.ps1`, `validate-macos.sh` e uma **checklist de laboratório** com os casos manuais. O **CI** do repositório corre o `selftest` do agente em Windows e macOS reais e o nível `lab` em *runners* descartáveis.

# 17. Ansible

O Ansible é **opcional** e articula o modo sem agente: `ansible/` contém 19 *playbooks* e os papéis `omxpatch_server` e `omxpatch_agent`. Em **Sistema** vê se o `ansible-playbook` está disponível. `omxpatch ansible-vars --tenant <slug>` gera as variáveis (inclui um token de registo). Os resultados são lidos do marcador `OMXPATCH_RESULT=` do *callback* JSON.

## Compilar os instaladores nos sistemas de origem
Os pacotes `.zip`/`.tar.gz` fazem-se a partir de Linux (`packaging/build_installers.sh`). Para obter também os instaladores nativos — **`.deb`/`.rpm` (Linux), `.exe` (Windows) e `.pkg` (macOS)** — compile cada um no SO a que se destina: `bash packaging/build/linux/build.sh`, `packaging\build\windows\build.ps1` (Inno Setup 6) e `bash packaging/build/macos/build.sh`. No GitHub, **Actions → installers → Run workflow** compila-os nos três sistemas, testa-os, junta-os com `SHA256SUMS` e pode criar uma Release. Detalhes, requisitos e opções (inscrição automática por ficheiro `enroll.env` para MDM/GPO, assinatura e notarização do `.pkg`): `packaging/build/README.md`.

# 19. Motor Ansible: atualização completa, CyberArk e equipamentos de rede (sem agente)

## 19.1 Análise dos scripts que já existiam
Antes desta versão os playbooks (`patch_*.yml`) aplicavam **um único pacote ou KB** por tarefa, escolhido a partir de uma vulnerabilidade, em Linux, Windows e macOS. Não faziam: atualização completa do sistema, atualização de todo o software instalado, nenhuma operação sobre CyberArk, nenhuma avaliação de equipamentos de rede, nem guardavam credenciais (assumiam chaves SSH do controlador). Os `patch_*.yml` mantêm-se para o fluxo «patch de uma vulnerabilidade»; o motor novo acrescenta o que faltava.

## 19.2 O que o motor faz
| Operação | O que faz | Playbook |
|---|---|---|
| Sistema operativo | Windows Update/WSUS; apt, dnf/yum, zypper (com «só segurança»); softwareupdate | `update_windows.yml`, `update_linux.yml`, `update_macos.yml` |
| Software e aplicações | winget e Chocolatey; snap e flatpak; Homebrew e Mac App Store | os mesmos (parâmetro `omx_scope`) |
| Tudo | sistema operativo e software | os mesmos |
| CyberArk | Cofre (Vault), CPM, PSM (Windows/WinRM) e PSMP (Linux/SSH), por esta ordem | `cyberark_upgrade.yml` |
| Rede e firewalls | **Avaliação só de leitura** de Check Point, FortiGate, Palo Alto, Cisco IOS/IOS-XE e NX-OS, Juniper Junos, Arista EOS | `net_assess.yml` |

**Fluxo:** *Avaliar* (só leitura: lista o que há por atualizar) → **OK explícito do administrador** → *Aplicar*. Aplicar exige uma avaliação bem-sucedida das últimas 24 h de cada ativo. Os resultados das avaliações de SO/software entram em **Atualizações disponíveis**. Os componentes CyberArk respeitam a ordem **Vault → CPM → PSM → PSMP**: cada etapa só arranca se a anterior terminou com sucesso (senão é cancelada).

## 19.3 Preparar
1. No controlador (servidor OMXPatch): Ansible instalado (o `install.sh` e o `update.sh` já o instalam e ativam. Se o menu **Sistema** ou o **Motor Ansible** disser que o Ansible está indisponível, a própria mensagem indica a causa — servidor Windows, desativado na configuração ou `ansible-playbook` não instalado — e o comando que a resolve. Diagnóstico e correção à mão: `sudo /opt/omxpatch/venv/bin/omxpatch ansible-doctor` e `… ansible-doctor --fix [--wheels <pasta wheels-ansible do pacote>] [--collections <pasta collections do pacote>]`, depois `sudo systemctl restart omxpatch omxpatch-worker`) e as coleções (`ansible-galaxy collection install -r ansible/requirements.yml -p /opt/omxpatch/venv/share/omxpatch/ansible/collections`; precisam de acesso ao Galaxy). Em `[ansible] enabled = true`.
2. Alvos **sem agente**: **Linux/macOS por SSH** e **Windows por WMI/DCOM + SMB** (por omissão; WinRM e SSH continuam disponíveis como alternativa por credencial ou por ativo). Requisitos e comandos de preparação no capítulo 19.8. Em **Motor Ansible → Testar ligação** valida-se cada ativo passo a passo.
3. **Menu Motor Ansible → Credenciais**: palavra-passe, chave SSH ou token de API. Ficam cifradas (Fernet), nunca aparecem na interface nem na auditoria e seguem para o Ansible num ficheiro temporário 0600 apagado no fim.
4. Em cada **ativo**: ligação «Sem agente (Ansible)», a credencial, e (conforme o caso) a **plataforma de rede** ou o **componente CyberArk**.

## 19.4 CyberArk (Vault, CPM, PSM, PSMP)
O motor trata do que é comum e seguro: pré-verificações (componente e serviços encontrados, ≥ 5 GB livres), **integridade do pacote** (SHA-256 obrigatório), **cópia de segurança** da configuração, paragem e arranque ordenados dos serviços, execução do **comando de atualização do fabricante**, **confirmação da versão final** e **reposição dos serviços** se algo falhar (o resultado diz onde está a cópia de segurança para o restauro manual).

O pacote do fabricante tem de estar no controlador (caminho absoluto) e o administrador indica o SHA-256, a versão alvo e escreve «ATUALIZAR» para confirmar. **O comando de atualização dos componentes Windows não vem fixo**: depende da versão (scripts «InstallationAutomation» ou o instalador do pacote) e tem de ser fornecido por si e **validado primeiro em laboratório**; o PSMP usa por omissão `rpm -Uvh` (com `--test` antes). As expressões regulares dos serviços e os caminhos de cópia de segurança estão em `ansible/group_vars/cyberark.yml` e podem ser ajustados. Siga também o procedimento de atualização do fabricante para a sua versão (janela de manutenção, cópia de segurança do Cofre, ordem dos componentes).

## 19.5 Switches, routers e firewalls
A avaliação **não altera nada no equipamento**.
- **FortiGate:** API REST (token de API só de leitura) — versão, modelo e firmware disponível indicado pelo FortiGuard.
- **Palo Alto:** API XML (chave de API de um perfil só de leitura) — versão, modelo e versões listadas por `request system software check`.
- **Check Point (Gaia):** SSH, `clish -c "show version all"` (o utilizador deve ter shell expert/bash por omissão para o Ansible).
- **Cisco IOS/IOS-XE, NX-OS, Juniper, Arista:** `show version` por `network_cli`.

A consola extrai versão e modelo, aplica a **política de versões** (menu *Avaliação de rede*: mínima, recomendada e «fim de suporte antes de», por plataforma e modelo — definida por si a partir dos avisos do fabricante; **não há catálogo embutido** para nunca recomendar versões desatualizadas) e cruza com os CVE conhecidos (correspondência aproximada: confirmar no aviso do fabricante). Veredictos: atualizado, atualização disponível, abaixo do mínimo, fim de suporte, vulnerável, indeterminado. **A atualização do firmware destes equipamentos continua a ser feita pelo procedimento do fabricante**; o motor diz o que atualizar e para que versão.

## 19.6 O que foi e o que não foi validado
Validado por testes automáticos: o Linux (avaliação real no próprio servidor de testes), a leitura de saídas reais de `softwareupdate`, `brew` e `mas` (macOS) com executáveis simulados, e os playbooks Windows, CyberArk (Windows e PSMP) e rede (FortiGate, Palo Alto, Check Point) contra módulos, APIs e comandos **simulados**. **Não foi testado** em Windows, macOS, CyberArk nem equipamentos de rede reais: valide em laboratório antes de produção, sobretudo a atualização CyberArk e as plataformas Cisco/Juniper/Arista (só verificadas na sintaxe). A integração com ITSM (ServiceNow, etc.) não cobre ainda estas operações: o OK é o do administrador na consola.

## 19.7 O agente como procuração (proxy) do Ansible e do PowerShell
Quando não é possível a operação sem agente — **sem WinRM, SSH nem WMI** — o agente OMXPatch do equipamento faz de **procuração**: cada comando que o Ansible (ou o administrador, na consola) quer executar é entregue ao agente como uma tarefa assinada pela consola e executado localmente — **PowerShell em Windows, shell POSIX em Linux/macOS** — devolvendo a saída e o código de saída. O agente só faz ligações de saída (HTTPS) para a consola: não se abre nenhuma porta no equipamento. Os ficheiros (`copy`, `win_copy`, …) seguem por um repositório temporário da consola, verificados por SHA-256. Todos os módulos do Ansible funcionam (a ligação chama-se `omx_agent`).

**Duas autorizações independentes** (por omissão, desligado):
1. **Consola:** Sistema → Configuração → *Agentes executam comandos do Ansible (procuração)* (`AGENT_EXEC_ENABLED`).
2. **Equipamento:** o administrador local executa `omxpatch-agent config allow-exec on` (ou inscreve o agente com `--allow-exec`; nos instaladores: `OMXPATCH_ALLOW_EXEC=1` no `enroll.env`, `/ALLOWEXEC` no `.exe`). Sem isto, uma consola comprometida não consegue executar nada nos equipamentos.

**Como usar:** no ativo, escolha **Acesso sem agente (Ansible) → Através do agente OMXPatch**; ou deixe o transporte direto e, com *Repetir através do agente se a ligação direta falhar* (`AGENT_EXEC_FALLBACK`), o motor usa o agente sozinho quando o ativo não tem credenciais ou a ligação direta está impossível (`UNREACHABLE`) — o detalhe do trabalho mostra as duas tentativas. Em **Agentes → Detalhe → Execução remota**, o administrador pode também correr um script PowerShell/shell e ver a saída.

**Segurança e limites:** as tarefas têm de estar assinadas pela consola; cada comando fica na auditoria do agente e da consola só com o resumo SHA-256 e o tamanho (nunca o conteúdo); comandos e saídas são apagados da base de dados logo após a execução (e, em qualquer caso, ao fim de 1 hora). Cada comando espera até `AGENT_EXEC_TIMEOUT_SECONDS`; durante uma sessão o agente consulta a consola a cada segundo (fora dela, de 5 em 5 minutos), por isso um *playbook* com muitas tarefas é mais lento do que por WinRM/SSH. O agente corre como SYSTEM/root: o `become` não é necessário. **Não foi testado em Windows real** (o caminho PowerShell segue o mesmo código, mas só foi validado em Linux, com o Ansible, o servidor e o agente reais).

**WMI/DCOM:** disponível como acesso direto sem agente (19.8); o agente como procuração serve quando nenhum acesso direto (WMI, SSH, WinRM) é permitido.

## 19.8 Acesso sem agente: WMI no Windows e SSH no Linux
**A mecânica:** o servidor OMXPatch liga-se diretamente ao equipamento, executa o trabalho (inventário, descoberta e instalação de atualizações, validação, controlos, CyberArk) e não deixa nada instalado. Todas as operações do capítulo 19 usam estes dois acessos.

**Linux/macOS — SSH.** Utilizador com **palavra-passe ou chave SSH** (credencial); para atualizar precisa de root ou de `sudo` sem palavra-passe (`NOPASSWD`) — ou marque na credencial «usar a palavra-passe também para sudo». A chave do equipamento é aceite na 1.ª ligação e guardada em `<dados>/ansible/known_hosts` (`ANSIBLE_SSH_ACCEPT_NEW`); se mudar, a ligação é recusada.

**Windows — WMI/DCOM + SMB (omissão).** Não é preciso instalar nem ativar nada no Windows (nem WinRM, nem OpenSSH): o servidor executa os comandos pelo WMI (`Win32_Process`) e troca a entrada, a saída e os ficheiros pela partilha administrativa `C$`. Precisa de:
1. **Conta de administrador** (credencial com palavra-passe; contas de domínio como `DOMINIO\utilizador`). Para **contas locais** (não de domínio): `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f`.
2. **Firewall** (PowerShell de administrador): `Enable-NetFirewallRule -DisplayGroup 'Windows Management Instrumentation (WMI)','File and Printer Sharing'` — abre TCP 135 (RPC/DCOM), 445 (SMB) e as portas RPC dinâmicas (49152–65535) entre o servidor OMXPatch e o Windows. Serviços «Windows Management Instrumentation» e «Remote Procedure Call» ativos; partilha administrativa `C$` ativa (omissão).
3. No servidor OMXPatch: a biblioteca `impacket` (incluída: `omxpatch ansible-doctor --fix`).

Cada comando demora cerca de 1–3 s (a ligação refaz-se em cada tarefa do Ansible); um *playbook* grande é mais lento do que com agente. Alternativa **WinRM** (HTTPS, NTLM) ou **SSH** (OpenSSH Server do Windows) por credencial/ativo/`ANSIBLE_WINDOWS_TRANSPORT`; e o **agente como procuração** (19.7) quando nenhum acesso direto é permitido.

**Testar ligação** (Motor Ansible → botão por ativo): resolve o nome, testa as portas, autentica e corre um comando real, mostrando a causa e o remédio de cada falha (porta bloqueada, credenciais recusadas, conta sem direitos de administrador, `sudo` com palavra-passe, chave do equipamento alterada…). Só lê: não altera nada.

**Validação:** o SSH foi testado de ponta a ponta com um servidor SSH real (palavra-passe, chave, `sftp`, chave aceite na 1.ª ligação, chave alterada recusada, Ansible real sobre o inventário gerado pela consola). O **WMI/DCOM/SMB foi testado contra um Windows simulado** (protocolo, ficheiros, estados de saída, erros) e com o Ansible real sobre a ligação `omx_wmi`; **não foi testado contra um Windows real** — valide primeiro com «Testar ligação» num equipamento de laboratório (as permissões DCOM/WMI variam com as políticas de cada domínio).

# 18. Referência rápida

- **Referência técnica completa** (parâmetros, comandos, rotas e perfis, API, integrações, boas práticas, tipos de tarefa): `REFERENCIA.md`, gerada a partir do código.
- **Comandos de administração** mais usados:

```bash
omxpatch initial-password          # super-administrador inicial
omxpatch reset-admin --email X --reset-mfa
omxpatch create-tenant --name "Cliente" --admin-email a@b.pt --license-until 2027-12-31
omxpatch agent-token --tenant cliente --ring 1 --days 7      # token de registo
omxpatch tls info | tls generate                              # certificados
omxpatch backup | backup list | restore <ficheiro> --force
omxpatch db status | db upgrade
omxpatch signing show | signing rotate
omxpatch capacity --benchmark --agents 50 --seconds 10
omxpatch intel-sync | correlate --tenant cliente
```


## 19.9 Instalar o agente por SSH ou WMI (sem agente prévio)

Em **Remediação → Motor Ansible → Nova operação → «Instalar o agente OMXPatch (por SSH/WMI)»** a consola copia o script de instalação para o equipamento, executa-o e confirma o registo. Requer o perfil de administrador e que o ativo já esteja definido «Sem agente (Ansible)» com credencial (19.3).

- **Linux/macOS:** SSH; se o utilizador não for root usa `sudo -n` (é preciso `NOPASSWD`). **Windows:** WMI/DCOM + SMB; o script `.ps1` vai para `C:\Windows\Temp` e corre com `powershell -ExecutionPolicy Bypass`.
- Cada instalação cria um **token de registo de uso único**, válido 1 dia, no anel do ativo. O script é apagado do equipamento no fim e o token nunca aparece nos resultados.
- O trabalho só dá «Concluído» quando o agente se **regista** no servidor (porta 4444; `AGENT_INSTALL_WAIT` segundos de espera, 90 por omissão). Se o script correr mas o agente não se registar, o resultado diz que o ativo não alcança a porta 4444.
- Ativos que já têm agente ativo não são elegíveis.

## 19.10 Fiabilidade de patches entre organizações e avisos conhecidos

**Patching → Patches → Avisos e fiabilidade** reúne duas fontes que alimentam o **Patch Intelligence** (verde / atenção / suspenso):

1. **Telemetria partilhada (opt-in, desligada por omissão).** Cada organização escolhe contribuir. O servidor calcula, por patch (mesmo identificador e sistema operativo), a taxa de sucesso, de *rollback* e de *crash* sobre **todas as organizações que partilham**. Garantias: reciprocidade (só vê o agregado quem também partilha); **k-anonimato** (agregado omitido com menos de 3 organizações ou 10 aplicações); nunca se mostram nomes, ativos nem valores por organização. Sucesso < 80 % ou *rollbacks* ≥ 10 % colocam o patch em **suspenso**.
2. **Avisos de problemas conhecidos.** Registe o patch (ex. `KB5031234`), o problema, a gravidade e o URL. `high`/`critical` → *suspenso*; as restantes → *atenção*. Os avisos globais (todas as organizações) só os cria o superadmin.

Os avisos podem ser desativados ou eliminados sem perder o histórico de telemetria.

## 19.11 Congelações, prazo limite e reinício com aviso

- **Períodos de congelação (blackout)** em **Patching → Anéis e janelas** (Janelas de manutenção): entre duas datas (inclusive, com fuso, anéis e grupo opcionais) **nenhum patch é libertado**. Só campanhas de emergência passam, e apenas se o período o permitir. A congelação prevalece sobre janelas e sobre o prazo limite.
- **Prazo limite da campanha** (campo no formulário da campanha): depois dessa data/hora o patch deixa de esperar pela janela de manutenção — nunca contorna uma congelação.
- **Aviso prévio de reinício** (minutos, por organização): o agente agenda o reinício com mensagem aos utilizadores (`shutdown -r +N` no Linux/macOS, `shutdown /r /t` no Windows) em vez do valor fixo de 2 min. Em **Agentes → Ações no agente** pode **agendar** (1 min a 7 dias) ou **cancelar** um reinício manual, o que permite diferir reinícios para fora do horário de trabalho.

## 19.12 SLA, envelhecimento e relatório agendado

**SLA e aging** (Painéis → SLA e aging) mostra, na janela escolhida (90 dias por omissão): cumprimento de SLA, MTTR e exposições abertas/atrasadas por categoria; envelhecimento das abertas (0–7, 8–30, 31–60, 61–90, > 90 dias); MTTR mensal; cobertura (ativos geridos, agentes ativos, sem agente) e as exposições mais antigas fora do prazo. Os prazos por categoria definem-se em Administração → Organizações.

- **Exportar CSV** com idade, prazo e estado de SLA de todas as exposições (UTF-8 com BOM; células que começam por `=`, `+`, `-`, `@` são neutralizadas contra injeção de fórmulas).
- **Relatório por e-mail** (semanal à segunda-feira ou mensal no dia 1) com o resumo e o CSV em anexo, enviado aos e-mails de Notificações da organização. Requer `[smtp]` configurado; «Enviar agora» testa o circuito.

## 19.13 Controlos compensatórios nas firewalls de perímetro (virtual patching)

Para uma exposição sem patch (ou antes de o aplicar), a consola pode **bloquear um IP/rede** ou **isolar um ativo** na firewall de perímetro — FortiGate, Palo Alto ou Check Point — como controlo compensatório com validade. **Desligado por omissão** (`NETCONTROL_ENABLED = true` para ativar).

**Segurança do desenho.** A consola **não escreve regras**: só altera a *pertença* de grupos que o administrador de rede já criou e para os quais já existe uma regra de bloqueio. O fluxo é *propor → simular → aprovar → aplicar → verificar → expirar/reverter*:

1. **Simular** (válida 24 h) liga-se a cada firewall, confirma que o grupo existe e lista o que faria.
2. **Aplicar** exige simulação recente; é **tudo-ou-nada** (se uma firewall falhar, as anteriores são desfeitas) e verifica o resultado. Passa pelo portão ITSM, se ativo.
3. **Validade (TTL)** por omissão 24 h (`NETCONTROL_DEFAULT_TTL_MINUTES`): o *worker* reverte sozinho. **Reverter** só retira o que a consola acrescentou.
4. **Proteções:** nunca bloqueia loopback, multicast, reservados, o servidor OMXPatch, os IP das próprias firewalls/equipamentos de rede nem `NETCONTROL_PROTECTED`; redes mais largas que `/24` (`NETCONTROL_MAX_BLOCK_PREFIX`) são recusadas; isolar exige um único endereço.

**Pré-requisitos (uma vez, por quem gere a firewall):**

- **FortiGate:** grupos de endereços `OMX-BLOCK` e `OMX-ISOLATE` + política de recusa que os usa. Token REST API com permissão sobre `firewall address` e `addrgrp`. A consola cria objetos `OMX-<ip>_<máscara>` e acrescenta-os ao grupo.
- **Palo Alto:** grupos de endereços **dinâmicos** com filtro de etiqueta `omx-block` e `omx-isolate` + regra de recusa. A consola regista/retira a etiqueta por User-ID (sem *commit*; a validade é nativa, `timeout`). Só endereços individuais.
- **Check Point:** grupos `OMX-BLOCK` e `OMX-ISOLATE` + regra de recusa na política. Na credencial indique o pacote de política (`cp_package`) e os *gateways* (`cp_targets`); a consola cria o host/rede, acrescenta ao grupo, **publica** e **instala a política**.

Em cada firewall: crie uma **credencial** «token de API» (Motor Ansible → Credenciais, com as opções da firewall), associe-a ao ativo (plataforma `fortios`/`panos`/`checkpoint`) e marque **«Aplicar controlos de perímetro nesta firewall»** no ativo. Depois, numa exposição, crie o controlo «Bloquear IP/rede na firewall de perímetro» ou «Isolar o ativo na firewall de perímetro».

**Não validado em equipamentos reais:** as três integrações foram testadas contra APIs simuladas com estado (HTTPS) que reproduzem os pedidos documentados; confirme em laboratório (versão do PAN-OS/FortiOS/Gaia) antes de usar em produção.

## 19.14 Menus e ligação ao OMXVuln

**Menu.** A barra superior tem 8 entradas; as agrupadas abrem um menu ao passar o rato (ou com o teclado). É o mesmo padrão do OMXGRC. Os itens de **Administração** só aparecem aos administradores, e **Tenants** e **Sistema** só ao superadmin.

**OMXVuln.** A recolha de ativos e vulnerabilidades é automática (parâmetro «Sincronização OMXVuln», 5 min por omissão). Em **Administração → Integrações → OMXVuln → Testar ligação** vê-se o estado (última tentativa, último sucesso, falhas seguidas) e corre-se o diagnóstico: URL, nome, porta, TLS, token e leitura de `/api/v1/findings` e `/api/v1/assets`. Requisitos no OMXVuln: token de API com leitura de *findings* e ativos (e, para fechar o ciclo, permissão para alterar estados e pedir scans); se o token vê vários tenants, indique o ID na opção `tenant_id`. Uma falha de ligação não fecha exposições; a recolha retoma sozinha quando a ligação voltar.


![Menu agrupado](img/menu-agrupado.png)

![Janelas de manutenção, congelações e aviso de reinício](img/janelas-congelacoes.png)

![Avisos e fiabilidade de patches](img/avisos-fiabilidade.png)

![SLA e aging](img/sla-aging.png)

![Motor Ansible — instalar o agente por SSH/WMI](img/motor-ansible.png)

![Ligação ao OMXVuln — diagnóstico](img/omxvuln-diagnostico.png)


## 19.15 Acesso sem agente: o que corre diretamente e o que exige Ansible

| Operação | Sem agente por SSH/WMI | Precisa do Ansible |
|---|---|---|
| Testar ligação | sim | não |
| Inventário (software, SO, IP, portas, reinício pendente) | sim | não |
| Descobrir atualizações (apt/dnf/zypper; Windows Update) | sim | não |
| Instalar o agente | sim | não |
| Aplicar atualizações e patches (apt/dnf/zypper; Windows Update, MSI, EXE) e validação | sim | não |
| winget, Chocolatey, Homebrew, CyberArk, equipamentos de rede, controlos | — | sim |

O estado de um ativo sem agente (inventário e atualizações em falta) funciona assim mesmo que o Ansible não esteja instalado. As operações da última linha exigem o motor (ou o agente); sem ele, a tarefa **falha logo com instruções** (não fica em fila).

**Nada falha em silêncio.** O *watchdog* do worker dá «Falhou» com a causa e o remédio a: tarefas penduradas além do limite (inventário 15 min; atualização 150 min; CyberArk 270 min; outras `ANSIBLE_TASK_TIMEOUT_MINUTES`), tarefas em fila que nenhum motor aceitou em `AGENTLESS_QUEUE_MINUTES` (worker parado), tarefas para ativos sem agente e para agentes sem contacto há mais de `AGENT_QUEUE_MAX_HOURS`. Notifica as falhas e mostra no **Centro de comando** um alerta crítico quando o worker não está a correr e o número de tarefas sem agente falhadas nas últimas 24 h; o **Motor Ansible** mostra uma faixa vermelha se o worker parou (`sudo systemctl restart omxpatch-worker`).


## 19.16 Fluxo simplificado: adicionar, recolher, detetar, corrigir

1. **Adicionar** — Ativos → Fluxo → *Adicionar equipamento*. Indique nome/IP, sistema operativo e o acesso (utilizador e palavra-passe, ou chave SSH). O servidor regista o equipamento, testa a ligação e mostra cada passo com a causa e o remédio das falhas. *Com agente*: descarregue o script de instalação e execute-o no equipamento.
2. **Recolher** — automático. Os ativos sem agente têm o inventário recolhido de 24 em 24 h e as atualizações de 6 em 6 h (`INVENTORY_HOURS`, `UPDATES_SCAN_HOURS`); em caso de falha o servidor espera 30 min antes de repetir e mostra o erro. Os agentes enviam o seu inventário e as suas atualizações.
3. **Detetar** — o servidor cruza o inventário com as vulnerabilidades (correlação periódica e OMXVuln) e mostra as exposições por ativo.
4. **Repositório** — com agente, as atualizações são transferidas para o servidor (repositório); sem agente, instalam-se da origem do sistema operativo.
5. **Aplicar** — em *Fluxo*, o botão «Criar plano de remediação» cria o plano e pede a **simulação**; só depois do seu **OK** é aplicado.

A página **Fluxo** resume as seis etapas por ativo (Ligação, Inventário, Atualizações, Vulnerabilidades, Repositório, Aplicação) e mostra sempre **um único próximo passo**.

![Fluxo: do equipamento ao patch aplicado](img/fluxo.png)

![Adicionar equipamento](img/adicionar-equipamento.png)


## 19.17 Aplicar sem agente e validar em equipamentos reais

**Aplicar sem agente (1.49).** Linux por SSH com `apt`, `dnf/yum` ou `zypper` (root ou `sudo` sem palavra-passe); Windows por WMI: o Windows Update é instalado como **SYSTEM** através de uma tarefa agendada temporária (a conta tem de ser administrador local), e os MSI/EXE do repositório são verificados por SHA-256 antes de executar. O reinício respeita a política da campanha e o aviso prévio configurado. A validação em ciclo fechado confirma a versão corrigida, o reinício do serviço e as portas.

**Validar no laboratório (só leitura).** Antes de ligar o OMXPatch a equipamentos de produção, corra no servidor:

```bash
omxpatch lab-check --linux root@10.0.0.20 --windows 'DOMINIO\\admin@10.0.0.30' --deep \
  --firewall fortios=https://10.0.0.1@TOKEN --omxvuln https://omxvuln.lab@TOKEN --out relatorio-lab
```

O comando testa ligação, autenticação, inventário, descoberta de atualizações e permissões para aplicar; lê os grupos das firewalls e corre o diagnóstico do OMXVuln. **Não altera nada** (o `--deep` cria e apaga logo uma tarefa agendada inofensiva no Windows). Gera `relatorio-lab.md` e `.json`, sem palavras-passe, com a causa e o que fazer em cada falha — é o que deve enviar se algo não funcionar. Código de saída 0 = tudo OK; 1 = há falhas; 2 = nada a validar.

**Testes automáticos.** O CI corre a interface num Chromium real, instala o `.deb` do servidor e o `.rpm` do agente e atualiza sobre uma instalação com dados, para detetar estes problemas antes de chegarem a si.


## 19.18 Endereço de ligação sem agente e acesso seguro ao Windows

**Endereço de ligação.** Em cada ativo sem agente, «Endereço de ligação sem agente» fixa o IP ou nome **interno** a que o servidor se liga. Sem ele, usa-se o IP e só depois o FQDN. O nome que o próprio equipamento declara (`hostname -f`) é informação e nunca é usado como destino.

**Windows sem abrir mais portas.** Por ordem de segurança: (1) **agente** — só ligações de saída (HTTPS, porta 4444), sem portas de entrada e sem guardar contas de administrador no servidor; (2) **WMI/SMB restrito** — regras `FPS-SMB-In-TCP` e `WMI-RPCSS-In-TCP`/`WMI-WINMGMT-In-TCP` só para o IP do servidor e perfis Domínio/Privado, WMI numa porta fixa (`winmgmt /standalonehost`), assinatura SMB obrigatória e SMBv1 desativado, conta dedicada com palavra-passe rotativa (LAPS) e sem *logon* interativo. O sem agente exige sempre uma conta de administrador local guardada (cifrada) no servidor; o agente não.


## 19.19 Diagnóstico rápido do acesso sem agente

```bash
sudo /opt/omxpatch/venv/bin/omxpatch status          # worker, Ansible e cada ativo sem agente (destino, modo, credencial, últimas tarefas)
sudo /opt/omxpatch/venv/bin/omxpatch ansible-doctor  # estado do Ansible; com --fix instala o que falta
sudo /opt/omxpatch/venv/bin/omxpatch lab-check ...   # validação só de leitura contra equipamentos reais (19.17)
```

O **Ansible só é necessário** para controlos, CyberArk, equipamentos de rede e winget/Chocolatey/Homebrew. O inventário, a descoberta de atualizações, a aplicação de patches e a validação em Linux/Windows usam SSH/WMI diretamente.


## 19.20 SSH por omissão em Linux e firewalls: versões, configuração e upgrades

O **SSH é o transporte por omissão** para servidores Linux e para equipamentos de rede sem agente (FortiGate, Palo Alto, Check Point, Cisco IOS/NX-OS, Junos, Arista). A API HTTPS só é usada se a credencial do ativo for do tipo «Token / chave de API».

| Fase | O que o OMXPatch faz por SSH | Resultado |
|---|---|---|
| Ligação | testa a porta, autentica e corre o comando de consulta do fabricante (`get system status`, `show system info`, `show version`…) | passo a passo na página do ativo e em *Fluxo* |
| Versões | `net_assess` (automático de 24 em 24 h, `NET_ASSESS_HOURS`) lê modelo, número de série e versão; no PAN-OS pergunta também as versões disponíveis | versão e *EoL* no ativo |
| Configuração | lê a configuração completa, guarda uma **cópia cifrada** (últimas 20) e indica quantas linhas mudaram desde a anterior | alerta de alterações fora de controlo |
| Upgrade | `net_upgrade`: **plano → cópia de segurança → passos → reinício → verificação da versão** | só com `NETUPGRADE_ENABLED` e a palavra «ATUALIZAR» |

**Proteções do upgrade de firmware** (desativado por omissão): (1) a simulação mostra o plano e nada executa; (2) o «aplicar» exige uma avaliação feita nas últimas 24 h, o interruptor `NETUPGRADE_ENABLED` e a palavra de confirmação; (3) antes de qualquer passo é guardada a configuração e, **se a cópia falhar, o upgrade é recusado**; (4) o primeiro passo que falhe interrompe tudo e **nunca** se reinicia depois de uma falha; (5) após o reinício o OMXPatch volta a ligar e só dá sucesso se a versão for a esperada. No PAN-OS o fluxo é embutido (download → install → restart); nas restantes plataformas o administrador indica passos próprios (um por linha, `{v}` = versão de destino), sem caracteres de shell.

> **Honestidade:** a recolha e o upgrade foram testados contra equipamentos **simulados**; o `lab-check` valida em equipamentos reais, só de leitura. Faça o primeiro upgrade num equipamento de laboratório, com acesso à consola.

## 19.21 Políticas de patching automático (modelo Endpoint Central)

Menu **Patching → Políticas automáticas**. A cadeia equivale à do ManageEngine Endpoint Central:

| Endpoint Central | OMXPatch |
|---|---|
| Sincronização do catálogo de patches | recolhas do agente ou por SSH/WMI (e OMXVuln) alimentam o repositório |
| Inventário e deteção de patches em falta | `inventory` + `update_scan` automáticos (Fluxo) |
| Política APD (aprovação e instalação automáticas) | **Política**: SO, gravidade, fabricante, «N dias após o lançamento», etiquetas |
| Grupo de teste e aprovação | **anel 0** como grupo de teste; observação (RingPolicy) e, opcionalmente, promoção só depois de aprovada por uma pessoa |
| Descarga central dos binários | uma única descarga para o repositório (com SHA-256); Linux sem agente usa o gestor de pacotes do SO |
| Janelas, prazo e reinício | janelas de manutenção, congelações, prazo (ignora janelas, nunca congelações), política de reinício com aviso e adiamento |
| Simulação prévia | `require_preflight` |

Em cada ciclo do worker, cada política ativa aprova os patches que cumprem os filtros e **não** têm alerta grave da Patch Intelligence, descarrega o instalador e cria **uma campanha por patch** (idempotente). A página de detalhe mostra, para cada patch do catálogo, porque entra ou não na política.

**Ainda não existe** (comparado com o Endpoint Central): servidores de distribuição e P2P para otimizar largura de banda (só há limite de kbps por campanha), sincronização de catálogo directamente dos fabricantes de aplicações de terceiros e WinRM nativo.


## 19.22 Catálogo de patches de terceiros (sincronizado dos fabricantes)

Menu **Gestão de patches → Catálogo suportado**. O servidor lê, por HTTPS e a cada `CATALOG_SYNC_HOURS` (12 h), a última versão publicada **pelo próprio fabricante**:

| Produto | Origem | Instalador |
|---|---|---|
| Google Chrome | API *Version History* da Google | MSI empresarial (`/qn /norestart`) |
| Microsoft Edge | `edgeupdates.microsoft.com` (traz SHA-256) | MSI |
| Mozilla Firefox | `product-details.mozilla.org` | MSI |
| Node.js (LTS) | `nodejs.org/dist` (SHA-256 do `SHASUMS256.txt`) | MSI |
| 7-Zip, Notepad++, Git for Windows | GitHub *Releases* (SHA-256 quando publicado) | EXE silencioso |

O catálogo é cruzado com o inventário (`AssetSoftware`): cada ativo Windows com versão inferior ganha uma atualização de origem «catalog» em *Patches em falta*, com o instalador do fabricante descarregado **uma só vez** para o repositório (central) e distribuído por campanhas ou **políticas automáticas** (19.21). Quando o agente passa a reportar a versão nova, a atualização fecha-se sozinha.

**Segurança:** os URL dos feeds são constantes do código (não vêm de dados externos) e passam pela validação anti-SSRF; só se aceita HTTPS; versões com caracteres estranhos são rejeitadas. Sem SHA-256 publicado (ex.: Chrome) o instalador só é aceite porque vem do domínio do fabricante por HTTPS — o hash é registado na primeira descarga e exigido depois. Falhas de um fabricante ficam visíveis no produto e não interrompem os outros.

> **Validado:** Chrome e Node.js foram lidos a sério (feeds reais). Edge, Firefox e GitHub só foram testados contra respostas simuladas no formato documentado (o ambiente de testes não os alcança): use «Sincronizar agora» e confira a coluna «Sincronização». Só Windows nesta versão; em Linux/macOS o gestor de pacotes do SO continua a ser a origem.

## 19.23 Definições do agente: servidor, porta e certificado

Menu **Endpoints → Definições do agente**. Tudo o que os agentes usam para falar com o OMXPatch fica num só sítio e pode ser alterado:

- **Servidor e porta** — URL do servidor de agentes, endereços alternativos (que os agentes adotam sozinhos), IP do servidor (entra no certificado e no ficheiro hosts dos agentes) e **porta TCP 4444** (`AGENT_PORT`; a alteração exige reiniciar o serviço). Os valores são gravados com cópia de segurança (Sistema → Configuração).
- **Testar a partir do servidor** — liga ao URL, apresenta o certificado recebido e compara-o com as impressões digitais publicadas aos agentes.
- **Certificado não reconhecido** — os agentes confiam por **impressão digital SHA-256 fixada** (não por AC). A página diz a causa provável (nome/IP do URL que **não consta no certificado**) e o instalador mostra a impressão apresentada vs. esperada. Resolução em dois passos: **preparar certificado novo** (ou **importar** o seu PEM + chave) → os agentes recebem a nova impressão digital no contacto seguinte → **promover** (exige a confirmação «OK» e reiniciar o serviço).
- **Instalação** — scripts gerados em *Agentes*, executados por **PowerShell** (`powershell -File …` / `Invoke-Command -ComputerName … -FilePath …`) ou por **SSH** (`ssh root@posto 'sh -s' < script.sh`); o posto liga-se à porta 4444 do servidor. A página mostra também os comandos de teste da porta (`Test-NetConnection`, `nc -zv`). Se a porta estiver fechada ou recusada, o instalador diz qual e porquê.

## 19.24 Menu (modelo Endpoint Central)

**Endpoints** (Fluxo e onboarding, Inventário de ativos, Agentes, Definições do agente, Linha de base) · **Gestão de patches** (Patches em falta, Catálogo suportado, Repositório, Testar e aprovar, Implementar, Automatizar, Janelas e anéis, Operações) · Exposição · Remediação · Validação · Administração.


## 19.25 Validação em sistemas reais (CI) e simulação prévia sem agente

O CI valida o acesso **sem agente** em sistemas operativos reais, não só em simulações:

| Alvo | Como | O que prova |
|---|---|---|
| Ubuntu 24.04, Debian 12, Fedora 40 | contentores com `sshd` real, utilizador com sudo | inventário, descoberta de atualizações, **simulação real (dry-run)**, **instalação de uma atualização**, validação e tentativa de reversão |
| Windows Server 2025 (runner GitHub) | administrador local criado para o teste, WMI/DCOM + SMB contra o próprio runner | autenticação, comando, inventário, Windows Update, simulação, serviço `wuauserv` e criação de tarefa agendada como SYSTEM |

**Limites honestos:** no Windows a ligação foi ao próprio runner (não a um servidor de domínio remoto, com firewalls e GPO) e **não se instala nenhum KB**; as firewalls (FortiGate, Palo Alto…) e o OMXVuln continuam sem equipamento real. Use `omxpatch lab-check` no seu laboratório; com `--apply` (só em máquina descartável) instala uma atualização e valida.

**Simulação prévia sem agente.** Um ativo sem agente deixa de ter uma simulação «limitada»: o servidor cria uma tarefa `simulate` executada por SSH/WMI. Linux: privilégios, espaço, reinício pendente e *dry-run* do gestor (`apt-get -s`, `dnf check-update`, `zypper --dry-run`) com versão atual → nova, pacotes afetados e **remoções (bloqueiam)**. Windows: administrador, espaço em C:, reinício pendente, KB já instalado e serviço Windows Update.

## 19.26 Reverter um patch

Na página da tarefa de um patch bem-sucedido, **Reverter patch** (confirmação «OK»). Linux: volta à versão anterior registada (`apt-get install pacote=versão`, `dnf downgrade`, `zypper --oldpackage`) e confirma a versão. Windows: desinstala o KB do Windows Update (`wusa /uninstall`). Funciona com agente e sem agente.

**Quando não é possível** (e o OMXPatch diz porquê): MSI/EXE/winget (sem reversão genérica), pacote que não estava instalado antes, KB que o Windows não deixa desinstalar (cumulativas), e — o caso mais comum no Linux — a **versão anterior já não existe nos repositórios** (muitos só guardam a última). Para ter reversão fiável mantenha um espelho/snapshot do repositório. Depois de uma reversão a atualização volta a aparecer como pendente e a tarefa original fica «revertida».

## 19.27 Scripts antes e depois da instalação

Em **Nova campanha** (só administradores): *pré-script* e *pós-script*. **Desligados por omissão** (`PATCH_SCRIPTS_ENABLED`) porque executam código como root/SYSTEM. Pré-script com código ≠ 0 → o patch **não** é instalado; pós-script falhado → o patch fica instalado e há um aviso (`post_script_ok = false`). Linux/macOS: shell; Windows: PowerShell. Correm com o agente (pedido assinado pela consola) ou por SSH/WMI; **no caminho Ansible (winget/Chocolatey/…) o patch falha com explicação em vez de ignorar os scripts**. Limite de 4000 caracteres; a criação da campanha fica auditada.

## 19.28 Chaves SSH fixadas por ativo

A chave SSH apresentada por cada equipamento é **fixada** na primeira ligação (`SHA256:…`, visível na ficha do ativo) e passa a ser exigida: se mudar, a ligação é recusada com a impressão fixada e a apresentada. Se a mudança for legítima (reinstalação), um administrador usa **Esquecer chave SSH** (confirmação «OK»); a próxima ligação fixa a nova. O teste de ligação mostra a chave e se foi fixada agora ou confere com a anterior.

## 19.29 Relatórios

Menu **Gestão de patches → Relatórios**: *Patches em falta por sistema* e *Conformidade por ativo* em **CSV** (separador «;», BOM UTF-8 para o Excel, fórmulas neutralizadas) e em página para **imprimir/guardar em PDF**. Com `REPORT_EMAIL_DAYS` > 0 o worker envia um **resumo por e-mail** (conformes, críticas/altas, ativos mais expostos) aos endereços da organização. O PDF é gerado pelo navegador; não há anexos nos e-mails.


## 19.30 Motor de atualizações: Ansible, Semaphore e AWX

Toda a mecânica de updates dos ativos **sem agente** — inventário, descoberta de atualizações, simulação, patch, reversão, validação e atualização do SO — corre agora num **motor de playbooks**, à escolha em *Administração → Motor de atualizações* (`UPDATE_ENGINE`):

| Motor | Quando | Como executa |
|---|---|---|
| **Semaphore** | configurado e ativo (modo *automático*) | API REST (token): cria chave, inventário, ambiente e *template* temporários, lança a tarefa, espera e lê a saída; apaga tudo no fim |
| **AWX / AAP** | configurado e ativo | API v2 (token OAuth2): inventário e credencial «Machine» temporários, *job template* persistente por playbook |
| **Ansible local** | Ansible instalado no servidor | `ansible-playbook` no próprio servidor |
| **Nativo SSH/WMI** | nenhum dos anteriores, ou escolhido | o motor próprio do OMXPatch (sem Ansible) |

**Como funciona.** O OMXPatch compõe **um script por tarefa**; o playbook `exec_linux.yml`/`exec_windows.yml` leva-o ao equipamento pela ligação do Ansible (SSH, WinRM, WMI) com *become*/SYSTEM e devolve `rc` + saída; o OMXPatch interpreta com os mesmos analisadores do agente. A lógica é igual em qualquer motor; o Semaphore/AWX tratam da ligação, dos privilégios, do registo e do **histórico** (cada execução fica no Semaphore/AWX com o texto «OMXPatch — tarefa N»). Os playbooks são os da pasta `ansible/` — o Semaphore/AWX clonam o repositório Git indicado (`ORCH_REPO_URL`, ramo e pasta configuráveis).

**Segredos.** Palavras-passe e chaves SSH **nunca** vão no texto do inventário: seguem como segredos do ambiente (Semaphore) ou como credencial (AWX) e são apagados após a execução. **Windows** por Semaphore/AWX liga por **WinRM** (o plugin WMI do OMXPatch só existe no Ansible local).

**Erros explícitos.** Token recusado, URL errado, certificado, projeto/organização em falta, repositório que não sincroniza, coleções em falta, sem ligação ao ativo, autenticação, sudo — cada um com a causa e o que fazer; um erro do motor nunca é silencioso nem faz o patch «passar». O que os playbooks não cobrem (macOS; MSI/EXE só no repositório local, sem URL HTTPS do fabricante e SHA-256) cai no motor nativo, com a razão no resultado.

**Pré-requisitos.** Semaphore/AWX com `ansible-core` e as coleções `ansible.windows` e `community.general` (as imagens oficiais incluem-nas; senão ative «coleções já instaladas» depois de as instalar), acesso de rede ao repositório e aos ativos, e — se correrem no mesmo servidor do OMXPatch — `[security] allow_loopback_outbound = true`.

**Validado.** O Semaphore foi testado **a sério** (versão compilada do código-fonte): criação de recursos, tarefa, segredos, leitura do resultado e limpeza; as tarefas de inventário, descoberta e simulação correram em Ubuntu real pelo Ansible local e pelo Semaphore; patch, scripts antes/depois e reversão correram com o Ansible real e um gestor de pacotes simulado. **Não validado:** o **AWX** (testado contra um servidor simulado segundo a API v2 documentada), o **Windows** por Semaphore/AWX/WinRM (scripts e interpretação testados, sem execução em Windows real por este caminho) e o *Active Directory*/Kerberos.


## 19.31 Repor dados de ativos (factory default)

*Administração → Organização → «Repor dados de ativos…»* (só administradores; atua **apenas na organização ativa**). Apaga todos os ativos e **tudo o que deles deriva**: software inventariado, exposições, **mitigações/controlos**, tarefas, campanhas, planos de operações, simulações, validações, descobertas de atualizações, avaliações e cópias de configuração de rede, alterações CMDB, sinais, telemetria e **agentes**. **Mantém** utilizadores, credenciais, definições, repositório de patches, políticas, catálogo, inteligência de ameaças e a **auditoria** (que regista a reposição).

**Salvaguardas.** Mostra primeiro quantos registos de cada tipo serão apagados; exige escrever `REPOR` **e** o nome exato da organização; cria uma **cópia de segurança completa** antes de apagar (se falhar, nada é apagado; repõe-se com `omxpatch restore`); tudo corre numa só transação (apaga tudo ou nada). Linha de comandos: `omxpatch reset-assets --tenant <slug>` mostra o que seria apagado; com `--yes` apaga.

**O que NÃO faz.** As mitigações **já aplicadas em equipamentos** (grupos de bloqueio em firewalls, EDR…) são apagadas só desta base de dados: **não são revertidas nos equipamentos**. A página mostra quantas são e exige confirmação expressa; reverta-as antes em *Remediação → Controlos*. Os **agentes** instalados nos postos deixam de ter registo (o servidor recusa-os): têm de ser inscritos de novo com um token novo. Ativos vindos de conectores (OMXVuln, cloud, diretório) podem **reaparecer** na próxima sincronização — desative o conector se não os quer.


## 19.32 Pré-requisitos e PostgreSQL

**Verificar:** `sudo /opt/omxpatch/venv/bin/omxpatch prereq` (o instalador corre-o no fim; `--strict` falha se faltar algo crítico, `--strict-all` também com recomendado). Mostra, para cada item, se está OK e **o comando que o corrige**. O que o instalador carrega: `python3`, `venv`, `pip`, `openssl`, `openssh-client`, **`sshpass`**, `curl`, `libpq5` (apt, com `.deb` de reserva offline); `ansible-core`, `pywinrm`, `jmespath`, `impacket`, `paramiko` e as **coleções** `ansible.windows`, `community.general`, `community.windows`, `ansible.posix`, `ansible.netcommon` (pacote offline); e o driver **`psycopg`** do PostgreSQL (puro, com a `libpq5` do sistema).

**PostgreSQL** (validado com o PostgreSQL 16): a base tem de ser **UTF-8** (`CREATE DATABASE omxpatch ENCODING 'UTF8' TEMPLATE template0;` — em `SQL_ASCII` o driver devolve bytes e a aplicação não arranca); URL `postgresql+psycopg://utilizador:palavra-passe@servidor:5432/omxpatch`; as migrações correm sozinhas no arranque (a 0005 alarga `tasks.type`). O backup usa `pg_dump` (formato personalizado, palavra-passe pelo ambiente); o restauro faz-se com `pg_restore -d omxpatch database.pgdump` (o `omxpatch restore` só repõe cópias SQLite).

## 19.33 Equipamentos Linux que imprimem texto no login

Desde a 1.57 o executor Linux dos playbooks (`ansible/exec_linux.yml`) usa o módulo `raw` e o script segue em base64, por isso **banners SSH, MOTD, mensagens de PAM ou `echo` no `.bashrc`/perfil já não fazem falhar** os jobs (antes: *«Module result deserialization failed: No start of json char found»*, em todos os inventários, descobertas e patches desse equipamento). Não é preciso Python no destino. Se usa Semaphore/AWX, o repositório Git dos playbooks tem de ter a versão atual da pasta `ansible/`.
