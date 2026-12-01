# Histórico de versões

A numeração é `1.<n>.<AAAAMMDD>`. Em `releases/<versão>/` (com `SHA256SUMS`) fica **apenas a versão atual**; as anteriores são removidas a cada nova versão (`packaging/prune_old_versions.sh`) e continuam acessíveis no histórico do git.

## 1.58.20261201 — Patches yum/dnf: repetição após limpar metadados e causa provável do erro
- **Patch em CentOS/RHEL (yum/dnf):** quando o descarregamento falha com *HTTP 404/403*, *«No more mirrors to try»* ou *repomd.xml* (metadados em cache desatualizados), o script **limpa a cache do repositório e repete a instalação uma vez** — antes a tarefa ficava «Falhou» mesmo quando bastava refrescar os metadados.
- **Mensagem com a causa provável** (também no motor nativo SSH): se o erro persistir, a saída começa por «CAUSA PROVÁVEL» — o repositório do fabricante já não publica o pacote (típico de CentOS 7/EL7 e repositórios de terceiros em fim de vida, p.ex. MariaDB el7) — e indica o que fazer (`yum clean all && yum makecache`, corrigir o repositório em `/etc/yum.repos.d` ou rejeitar o patch). Mensagem própria para bloqueio do gestor de pacotes (`dpkg` lock).
- Testes: repetição bem-sucedida após limpar a cache e 404 persistente com explicação; CI sem root (sudo falso nos testes) e teste de pré-requisitos independente de `paramiko`/`impacket`.

## 1.57.20261201 — Correção: todas as descobertas/inventários Linux falhavam com «No start of json char found»
- **Executor Linux (`ansible/exec_linux.yml`) passa de `ansible.builtin.shell` para `ansible.builtin.raw`.** O módulo `shell` devolve JSON e o Ansible falha com *«Module result deserialization failed: No start of json char found»* quando o equipamento imprime texto antes do resultado (banner SSH, MOTD, `echo` no `.bashrc`/perfil, mensagens de PAM). Como inventário, descoberta, simulação, patch, reversão e atualização do SO passam todos por este executor, **falhavam todos** nesses equipamentos. O `raw` não precisa de Python no destino nem lê JSON; o script segue em base64 (sem problemas de aspas) e as secções `@@nome` da saída toleram ruído antes e depois.
- Teste novo a garantir que o executor não depende do módulo `shell` nem de Python no destino.

## 1.56.20261201 — PostgreSQL validado, reposição de ativos, motor de playbooks sem root e verificação de pré-requisitos
- **Verificação dos pré-requisitos** (`omxpatch prereq`): Python, SSH/`sshpass`, `curl`, Ansible e coleções, bibliotecas (paramiko, impacket, pywinrm, jmespath), driver da base de dados e pasta de dados — com a correção de cada falta. O `install.sh`/`update.sh` correm-no no fim; o CI dos instaladores falha (`--strict-all`) se o pacote `.deb` não deixar tudo carregado numa instalação limpa. O instalador passa a incluir o **driver PostgreSQL** (`psycopg` puro + `libpq5` do sistema, para o pacote não passar o limite de 100 MB do GitHub) e o `curl`.
- **PostgreSQL validado a sério** (PostgreSQL 16 real: 578 testes passados, 0 falhas). Defeitos que só o PostgreSQL revelava: `tasks.type` era `VARCHAR(12)` e as ações de boas práticas (`practice_apply`/`practice_rollback`) **não podiam ser guardadas** (migração 0005 → 24); o backup com `pg_dump` ligava-se ao sítio errado (a URL do SQLAlchemy levava o sufixo do driver). A base tem de ser **UTF-8** (em `SQL_ASCII` o driver devolve bytes).
- **Repor dados de ativos (factory default):** apaga os ativos e tudo o que deles deriva (software, exposições, **mitigações**, tarefas, campanhas, simulações, validações, agentes…) de UMA organização, com pré-visualização, cópia de segurança automática, confirmação escrita (`REPOR` + nome da organização) e aviso de que as mitigações aplicadas em equipamentos **não são revertidas lá**. CLI: `omxpatch reset-assets`. Mantém utilizadores, credenciais, definições, repositório de patches e auditoria.
- **Motor de playbooks (regressões corrigidas):** com utilizador SSH **sem root** o inventário falhava («Missing sudo password») — os privilégios passam para o script (`sudo -n`) e o `become` só entra com palavra-passe de sudo; **validação** e **atualização do SO** passam a scripts (sem módulos Ansible no destino); Windows por WMI no Ansible local, ou sem a coleção `ansible.windows`, usa o motor nativo (validado) com a razão explícita; mensagens para `sshpass` em falta e sudo.
- **Testes novos de ponta a ponta:** o fluxo por omissão em produção (Ansible + SSH real com palavra-passe e utilizador sem root), MFA/TOTP completo (ativar, entrar, código errado, repetição, recuperação), PostgreSQL real, reposição de ativos.
- **Não validado:** AWX real; Windows por Semaphore/AWX/WinRM e por Ansible local em Windows real; Kerberos/AD; fontes de inteligência (NVD, KEV, EPSS) só com dados simulados (inacessíveis a partir do ambiente de teste); Edge/Firefox/GitHub no catálogo de terceiros; firewalls, upgrade de firmware e OMXVuln sem equipamento real.

## 1.55.20261130 — Motor de atualizações: Ansible, Semaphore e AWX
- **Toda a mecânica de updates dos ativos sem agente passa para um motor de playbooks** à escolha (*Administração → Motor de atualizações*): **Semaphore**, **AWX / AAP** ou **Ansible local**, com o motor nativo SSH/WMI só como último recurso. Inventário, descoberta de atualizações, simulação, patch (com scripts antes/depois), reversão, validação e atualização do SO.
- **Um script por tarefa:** o OMXPatch compõe o script, os playbooks `exec_linux.yml`/`exec_windows.yml` levam-no ao equipamento (SSH, WinRM, WMI; become/SYSTEM) e o OMXPatch interpreta o resultado com os analisadores do agente — a lógica é igual em qualquer motor.
- **Semaphore (testado a sério, binário compilado do código-fonte):** token da API; recursos temporários (chave, inventário, ambiente, template) criados e **apagados** em cada execução; segredos como segredos do ambiente, nunca no texto do inventário; espera pela saída completa; erros explícitos (token, URL, certificado, projeto, coleções, ligação, sudo).
- **AWX / AAP (só contra um servidor simulado segundo a API v2 documentada):** credencial «Machine» e inventário temporários, *job template* persistente por playbook, projeto sincronizado do Git.
- **Windows por Semaphore/AWX liga por WinRM** (o plugin WMI só existe no Ansible local). MSI/EXE por URL do fabricante com SHA-256 verificado no destino.
- **Defeitos reais apanhados pelos testes:** versão sem quebra de linha a colar-se ao marcador seguinte; código de saída do gestor de pacotes lido depois de outro comando (falha apareceria como sucesso); corrida do Semaphore a marcar a tarefa como terminada antes de gravar a saída.
- **CI:** novo job `orchestrator-real` (Semaphore real + Ansible real num Ubuntu real). 24 testes novos.
- **Não validado:** AWX real; Windows por Semaphore/AWX/WinRM em Windows real; Kerberos/AD.

## 1.54.20261129 — Validação em sistemas reais, simulação sem agente, reversão, scripts, chaves SSH e relatórios
- **CI com sistemas operativos reais:** contentores Ubuntu 24.04, Debian 12 e Fedora 40 com `sshd` real (inventário, descoberta, simulação, **instalação a sério**, validação, reversão) e um **Windows Server 2025** real (WMI/DCOM + SMB: autenticação, inventário, Windows Update, simulação, tarefa SYSTEM). Primeira evidência real do acesso sem agente; só o runner Windows contra si próprio, sem instalar KB.
- **Defeitos reais apanhados por esses testes:** `lab-check` no Windows rebentava na limpeza do diretório temporário e na consola cp1252 (sem imprimir o relatório); um *stub* duplicado no agente **anulava** o novo executor de reversão (apanhado pelo ruff).
- **Simulação prévia real sem agente** (SSH/WMI): *dry-run* do gestor de pacotes, espaço, reinício pendente, KB instalado; deixa de ser «limitada».
- **Reverter patch** (agente e sem agente): Linux volta à versão anterior; Windows desinstala o KB. Diz quando não é possível (MSI/EXE, versão já fora dos repositórios).
- **Scripts antes/depois da instalação** (administradores; desligados por omissão): pré-script falhado impede a instalação; no caminho Ansible recusa em vez de ignorar.
- **Chaves SSH fixadas por ativo** (1.ª ligação, mudança recusada, «Esquecer chave SSH»).
- **Relatórios** (CSV, imprimir) e **resumo periódico por e-mail**.
- **Ainda não existe:** servidores de distribuição/P2P, WinRM nativo, instalação de software, catálogo de terceiros fora do Windows, firewalls/OMXVuln validados em equipamentos reais. 25 testes novos.

## 1.53.20261129 — Catálogo de terceiros dos fabricantes, definições do agente e menu ao estilo Endpoint Central
- **Catálogo de patches de terceiros sincronizado diretamente dos fabricantes:** Chrome, Edge, Firefox, Node.js (LTS), 7-Zip, Notepad++ e Git for Windows. Última versão lida por HTTPS (a cada 12 h), cruzada com o inventário; instalador descarregado uma só vez para o repositório (SHA-256 do fabricante quando existe, ou registado na 1.ª descarga). Página *Catálogo suportado* com estado por produto, «Sincronizar agora» e ativar/desativar. Falhas de um fabricante ficam visíveis e não param os outros.
- **Definições do agente** (*Endpoints → Definições do agente*): URL, endereços alternativos, IP e **porta (4444)** editáveis; teste de ligação e certificado a partir do servidor; diagnóstico do «certificado não reconhecido» (nome/IP fora do SAN); rotação segura (preparar → publicar → promover) e importação de certificado próprio; comandos de instalação por PowerShell e SSH.
- **Instalador dos agentes:** erros explícitos para porta sem resposta, ligação recusada e certificado não reconhecido (impressão digital apresentada vs. esperada).
- **Menu reorganizado** como no Endpoint Central: Endpoints · Gestão de patches (Patches em falta, Catálogo, Repositório, Testar e aprovar, Implementar, Automatizar, Janelas e anéis) · …
- **Correção do CI da 1.52:** `import` por usar em `apd.py` (ruff).
- **Validação:** Chrome e Node.js testados contra os feeds reais; Edge, Firefox e GitHub só contra respostas simuladas. Só Windows no catálogo de terceiros. Manual 19.22–19.24. 20 testes novos.

## 1.52.20261129 — SSH por omissão em firewalls e políticas de patching automático (modelo Endpoint Central)
- **Firewalls e equipamentos de rede por SSH (por omissão):** FortiGate, Palo Alto, Check Point, Cisco IOS/NX-OS, Junos e Arista são geridos por SSH com utilizador + palavra-passe/chave; a API só se a credencial for um token. Recolha automática (24 h) de **modelo, série e versão**, **cópia cifrada da configuração** (últimas 20) com contagem de linhas alteradas, e teste de ligação com o comando de consulta do fabricante. Onboarding com seletor de plataforma.
- **Upgrade de firmware guardado:** `net_upgrade` com plano (simulação), cópia de segurança obrigatória, passos validados (PAN-OS embutido; restantes definidos pelo administrador), paragem no primeiro erro, reinício e verificação da versão. Desativado por omissão (`NETUPGRADE_ENABLED`) e com confirmação «ATUALIZAR».
- **Políticas de patching automático (APD):** nova página *Patching → Políticas automáticas*: filtros (SO, gravidade, fabricante, dias após lançamento, etiquetas), aprovação automática sem alertas graves, descarga central, grupo de teste (anel 0) com observação, janelas, prazo e reinício. Uma campanha por patch, idempotente; pré-visualização do catálogo.
- Manual 19.20 e 19.21 (mapeamento Endpoint Central e lacunas: servidores de distribuição/P2P, catálogo de terceiros, WinRM nativo). 11 + 3 testes novos.
- **Não validado em equipamentos reais:** recolha e upgrade das firewalls (só simulados; use `omxpatch lab-check`).

## 1.51.20261129 — Uma só regra para «sem agente» e `omxpatch status`
- **Defeito corrigido:** a **simulação** bloqueava itens com «Sem agente nem ligação Ansible: não é possível simular» em ativos com credencial cuja coluna «ligação» tinha ficado «agente» (defeito antigo do inventário, ou edição posterior do ativo). A simulação, o painel do Motor Ansible, o inventário, o Centro de comando e o SLA usavam regras diferentes; passam todos a usar a mesma (`exec_mode`: agente ativo → agente; senão, credencial/utilizador/transporte/endereço → sem agente).
- Editar um ativo já não o reverte para «agente»; só um **agente real** tira o ativo do acesso sem agente.
- **Migração 0004:** repõe todos os ativos configurados para SSH/WMI e sem agente ativo (e as suas tarefas em fila).
- **`omxpatch status`:** diagnóstico num só ecrã — worker, Ansible e, por ativo sem agente, destino, modo, credencial, utilizador e as últimas tarefas com a primeira linha do erro.

## 1.50.20261129 — Endereço de ligação sem agente e lab-check mais fiável
- **Defeito corrigido:** o servidor ligava-se ao **FQDN** declarado pelo equipamento (por vezes um nome externo) em vez do IP interno, e depois do inventário esse nome passava a ser o destino — o SSH/WMI falhava com «tempo excedido». Agora existe o campo **«Endereço de ligação sem agente»** (no ativo e no assistente «Adicionar equipamento»), que a descoberta **nunca** reescreve; sem ele, usa-se o **IP** e só depois o FQDN. Aplica-se a SSH, WMI, testes de ligação e firewalls.
- **`omxpatch lab-check`:** já não grava nada no servidor (base de dados, chaves e known_hosts numa pasta temporária que é apagada); testa **todas** as portas e dá a dica de firewall específica (regras `FPS-SMB-In-TCP` e `WMI-*`) em vez de parar na primeira; mostra `yum`/`dnf` corretamente e avisa quando o sistema não publica metadados de erratas (ex. CentOS 7).

## 1.49.20261129 — Aplicar sem agente e sem Ansible, testes de interface e de instalação, validação em equipamentos reais
- **Aplicar patches, validar e atualizar sem agente e sem Ansible** (`engine/native_patch.py`): Linux por **SSH** (apt, dnf/yum, zypper; `sudo -n`; versão antes/depois; reinício com aviso prévio; atualização do sistema por avaliar/aplicar, só segurança, snap/flatpak em «tudo») e Windows por **WMI** (Windows Update instalado como **SYSTEM** através de uma tarefa agendada, porque o Windows Update recusa instalar numa sessão remota; MSI/EXE do repositório com verificação SHA-256 e argumentos validados). Validação em ciclo fechado (versão corrigida, serviço reiniciado, portas). O Ansible passa a ser só o recurso para o que o nativo não cobre (winget/Chocolatey/Homebrew, CyberArk, equipamentos de rede, controlos). Sem root nem sudo, falha logo com a causa e o remédio.
- **Testes de interface:** (1) todas as páginas e todas as rotas GET sem parâmetros abrem, têm título e corpo próprios e não mostram erros de modelo (`tests/test_ui_pages.py`); (2) job `ui` no CI com Chromium real: páginas, menu agrupado, formulário de onboarding e erros de JavaScript/CSP, com capturas como artefacto. O navegador real apanhou logo um estilo *inline* bloqueado pelo CSP em «SLA e aging» (corrigido).
- **Testes de instalação e atualização:** o CI dos instaladores instala o `.rpm` numa distribuição RPM (Fedora), instala o `.deb` do servidor **a sério** (serviço a responder, versão certa), atualiza-o sobre a instalação existente confirmando que os **dados se mantêm**, e remove-o. Teste de migração: uma base de dados da 1.40 é migrada sem perder dados e com os ativos reparados.
- **`omxpatch lab-check`** — validação **só de leitura** em equipamentos reais: servidores Linux (SSH) e Windows (WMI; `--deep` prova a permissão SYSTEM), grupos nas firewalls FortiGate/Palo Alto/Check Point e a API do OMXVuln. Gera relatório Markdown e JSON (sem palavras-passe) com ✔/⚠/✘, a causa e o que fazer, para enviar para análise.
- **Ainda não validado em equipamentos reais:** WMI/Windows Update remoto, firewalls e OMXVuln — use `omxpatch lab-check` no laboratório.

## 1.48.20261129 — Fluxo simplificado: adicionar, recolher, detetar, corrigir
- **«Adicionar equipamento»** (Ativos → Fluxo → botão): um só passo — nome/IP, sistema operativo, utilizador e palavra-passe (ou chave SSH) — e o servidor cria a credencial e o ativo, **testa a ligação** (SSH/WMI, passo a passo, com a causa e o remédio de cada falha) e pede logo o **inventário** e a **descoberta de atualizações**. Em «com agente» oferece o script de instalação.
- **Recolha automática sem agente:** o worker pede sozinho o inventário (24 h, `INVENTORY_HOURS`) e as atualizações (6 h) dos ativos sem agente, com espera de 30 min após falhas. «Descobrir agora» passa a incluir também os ativos sem agente.
- **Vista «Fluxo»** (Ativos → Fluxo): por ativo, as 6 etapas — Ligação, Inventário, Atualizações, Vulnerabilidades, Repositório, Aplicação — e o **único próximo passo** (testar ligação, inventariar, descobrir, criar plano de remediação). A aplicação continua a exigir simulação e o seu OK.
- Repositório: ativos com agente descarregam para o servidor; os sem agente instalam da origem do SO (mostrado como tal).

## 1.47.20261129 — Acesso sem agente corrigido de raiz e erros garantidos
- **Defeito principal:** depois de um inventário, o ativo «sem agente» passava a «agent» (o inventário tratava-o como vindo de um agente). Saía do painel do Motor Ansible e as tarefas seguintes ficavam **«Em fila» para sempre**, à espera de um agente que não existe. Corrigido na origem; uma migração (0003) repõe os ativos já afetados e passa as suas tarefas em fila para o acesso sem agente.
- **Inventário e descoberta de atualizações sem agente e sem Ansible:** executados diretamente por **SSH (Linux/macOS)** e **WMI (Windows)**, com a mesma lógica do agente (apt/dnf/zypper e Windows Update). Botão «Descobrir atualizações (sem agente)» na página do ativo. O Ansible deixa de ser pré-requisito para ver o estado de um ativo.
- **Erros garantidos — nada falha em silêncio:** novo *watchdog* no worker que dá erro explícito (causa e o que fazer) a tarefas sem resposta do motor (pendurada além do limite por tipo), em fila sem nenhum motor a aceitar (worker parado), ou para ativos sem agente; tarefas sem agente quando o Ansible está desativado falham logo com instruções. O resultado tardio de uma tarefa já dada como falhada é descartado. As falhas são registadas e notificadas.
- **Worker visível:** alerta crítico no Centro de comando e faixa vermelha no Motor Ansible quando o worker não completa ciclos; contador de tarefas sem agente falhadas nas últimas 24 h.
- «Testar ligação»: a falta de `sudo` passa a aviso (⚠) em vez de falha — o inventário e a avaliação funcionam sem root; só aplicar atualizações o exige.
- Parâmetros novos (Sistema → Configuração): tempo máximo de tarefas sem agente, tempo em fila e abandono de tarefas para agentes sem contacto.
- Ainda dependem do Ansible (com erro claro se faltar): aplicar atualizações/patches, validação e controlos em ativos sem agente.

## 1.46.20261129 — Pacotes e instaladores refeitos
- Pacotes e instaladores nativos (.deb, .rpm, .pkg, .exe) reconstruídos a partir do código que passou o CI completo. Sem alterações funcionais face à 1.45.

## 1.45.20261128 — Manuais e capturas atualizados
- Manuais de utilização e de administração atualizados para a 1.45: mapa do menu agrupado, caminhos de menu corrigidos (Patching, Remediação, Painéis, Administração) e capturas novas de SLA e aging, janelas e congelações, avisos e fiabilidade, instalação do agente por SSH/WMI e diagnóstico do OMXVuln.
- Todas as capturas dos manuais foram refeitas com o menu novo.
- Pacotes e instaladores reconstruídos. Sem alterações funcionais face à 1.44.

## 1.44.20261128 — Correções de interface detetadas nas capturas de ecrã
- **Janelas de manutenção:** os «Períodos de congelação» e o «Aviso prévio de reinício» (1.41) não apareciam na página — o conteúdo tinha ficado dentro do bloco do título. Corrigido; o teste passa a verificar o corpo da página.
- **Ligação ao OMXVuln:** a página mostrava sempre «ainda sem tentativas», mesmo com a recolha registada (um nome de variável colidia com uma macro do modelo). Corrigido, com teste ao conteúdo.
- Mensagem de falha de ligação ao OMXVuln mais curta (mostra o servidor, sem o texto interno da biblioteca).
- Avisos e fiabilidade: botão «Guardar» com o tamanho normal.
- Atualização testada de ponta a ponta: instalação da 1.40 com dados, `update.sh` da 1.43, base de dados migrada (colunas novas acrescentadas), dados mantidos e `/healthz` a responder.

## 1.43.20261128 — Pacotes refeitos com as correções do CI
- Pacotes reconstruídos a partir do código que passou o CI completo (bandit, testes em Python 3.9, 3.11 e 3.13, compatibilidade do agente 3.8–3.13, Windows e macOS).
- Sem alterações funcionais face à 1.42: dois avisos do bandit justificados (`nosec`) no transporte SSH e na instalação remota do agente, e o teste do `ansible-doctor` independente das bibliotecas `paramiko`/`impacket`.

## 1.42.20261128 — Menus simplificados e ligação monitorizada ao OMXVuln
- **Menu em 8 entradas** (era 27 itens numa só linha), agrupado em dropdowns com o mesmo padrão visual do OMXGRC: Centro de comando · Painéis (Executivo, SLA e aging, Conformidade) · Ativos (Ativos, Agentes, Linha de base) · Exposição (Exposição e risco, Inteligência, Sinais, IA) · Patching (Patches, Atualizações, Origens e simulações, Campanhas, Anéis e janelas, Operações e boas práticas) · Remediação (Controlos, Motor Ansible, Autónomo) · Validação (Validação, Simulação) · Administração (Integrações, Utilizadores, Organização; Tenants e Sistema só para superadmin). Todas as páginas e endereços mantêm-se.
- **OMXVuln — recolha automática com estado visível:** cada recolha periódica (ativos + vulnerabilidades) regista sempre o resultado, com sucesso ou falha, o último sucesso e as falhas seguidas — também quando a ligação está só no ficheiro de configuração. Antes, uma falha só ficava no registo do servidor. O Centro de comando mostra esse estado.
- **Integrações → OMXVuln → «Testar ligação»:** diagnóstico passo a passo (URL, nome, porta, TLS, token, leitura de vulnerabilidades e de ativos) com a causa e o remédio de cada falha (401/403/404/429, certificado, tempo excedido).
- Respostas da API do OMXVuln embrulhadas (`items`, `results`…) são aceites também nas vulnerabilidades.
- Uma falha de ligação nunca fecha exposições nem apaga dados.

## 1.41.20261128 — Instalar agentes à distância, fiabilidade de patches, congelações, SLA e controlos de perímetro
- **I8 — Instalar o agente por SSH/WMI** (Motor Ansible → «Instalar o agente OMXPatch»): copia e executa o script da consola com um token de uso único, apaga-o e só conclui quando o agente se regista. Linux/macOS por SSH (`sudo -n`), Windows por WMI/DCOM + SMB.
- **I1 — Fiabilidade de patches entre organizações (opt-in)** e **avisos de problemas conhecidos** (Patches → Avisos e fiabilidade): taxa de sucesso/rollback agregada e anónima (reciprocidade e k-anonimato: ≥ 3 organizações e ≥ 10 aplicações) e avisos por patch (globais ou da organização) que levam o Patch Intelligence a *atenção* ou *suspenso*.
- **I3 — Congelações (blackout), prazo limite e reinício com aviso**: períodos de congelação por datas/anel/grupo (a congelação prevalece sobre janelas e prazo; emergência só se permitido); prazo limite por campanha; aviso prévio de reinício configurável (Linux/Windows/macOS); agendar/cancelar o reinício de um equipamento a partir da consola.
- **I5 — SLA, aging e cobertura** (menu «SLA e aging»): cumprimento de SLA, MTTR por categoria e por mês, envelhecimento, cobertura e mais antigas em atraso; **exportação CSV** (neutraliza injeção de fórmulas) e **relatório agendado por e-mail** (semanal/mensal) com CSV em anexo.
- **V1 — Controlos compensatórios nas firewalls de perímetro** (virtual patching; desligado por omissão): bloquear IP/rede ou isolar um ativo no FortiGate, Palo Alto e Check Point, só por pertença a grupos pré-criados; simular → aprovar → aplicar (tudo-ou-nada) → verificar → expirar (TTL) / reverter; redes e endereços protegidos, prefixo máximo.
- Testes novos com firewalls simuladas (HTTPS com estado), SSH/WMI simulados, SMTP simulado. **Firewalls e WMI não validados em equipamentos reais.**

## 1.40.20261128 — Acesso sem agente: WMI (Windows) e SSH (Linux)
- **Camada de transportes sem agente** (`omxpatch/transports`): SSH (paramiko; palavra-passe/chave, `sftp`, chave aceite na 1.ª ligação ou exigida, sudo) e **WMI/DCOM + SMB** (impacket) para Windows — sem WinRM e sem SSH no Windows.
- Nova ligação Ansible **`omx_wmi`**: os módulos do Ansible para Windows (win_updates, win_shell, win_copy…) correm sobre o WMI. O **WMI passa a ser o acesso por omissão ao Windows** sem agente (`ANSIBLE_WINDOWS_TRANSPORT`; WinRM e SSH por credencial ou ativo); o Linux usa SSH.
- Mecânica refeita: todos os trabalhos sem agente (inventário, validação, controlos, atualizações, CyberArk) usam o mesmo inventário com credenciais cifradas e a mesma resolução de transporte (o antigo inventário fixo em WinRM foi removido).
- **Testar ligação** por ativo (Motor Ansible): nome, portas, autenticação e comando real, com a causa e o remédio de cada falha.
- Dependências `impacket` e `paramiko` incluídas nos pacotes (offline); `omxpatch ansible-doctor` verifica-as.
- Testes: SSH real (sshd local, Ansible real), WMI contra um Windows simulado e Ansible real sobre `omx_wmi`. **WMI não testado em Windows real.**

## 1.39.20261123 — Agente como procuração (proxy) do Ansible e do PowerShell
- Nova ligação Ansible `omx_agent`: os comandos do Ansible são executados pelo agente do equipamento (PowerShell em Windows, shell POSIX nos restantes), sem WinRM, SSH nem portas de entrada; ficheiros por repositório temporário com SHA-256. Validado de ponta a ponta com o Ansible, o servidor e o agente reais (Linux).
- Agente: tarefa `exec` (executar/copiar/ler), permissão local obrigatória (`omxpatch-agent config allow-exec on`, `enroll --allow-exec`, `OMXPATCH_ALLOW_EXEC` nos instaladores) e ativação na consola (`AGENT_EXEC_ENABLED`); auditoria só com resumos; consulta de 1 s durante uma sessão de comandos.
- Motor Ansible: «Transporte do Ansible → agente» por ativo e repetição automática através do agente se a ligação direta falhar (`AGENT_EXEC_FALLBACK`). Agentes → Detalhe → «Execução remota» para comandos PowerShell/shell.
- Comandos e saídas são apagados da base de dados após a execução; limite de pedidos por agente elevado a 300/min.
- WMI/DCOM não implementado (ver manual 19.7).
- Corrigido: «Host key verification failed» — o SSH usa um `known_hosts` na pasta de dados do serviço (a «home» do utilizador do serviço é só de leitura) e aceita a chave na 1.ª ligação (`ANSIBLE_SSH_ACCEPT_NEW`, ou por credencial).
- Corrigido: uma firewall (FortiGate…) escolhida na atualização do SO era tratada como Linux; a consola explica que é um equipamento de rede e a «Avaliação de rede» assume a plataforma provável.

## 1.38.20261122 — Windows sem WinRM
- Credencial com «Windows: como ligar → SSH» (OpenSSH Server do Windows, palavra-passe ou chave SSH): o motor Ansible liga-se por SSH com shell PowerShell, sem WinRM. Uma credencial de chave SSH num ativo Windows usa SSH automaticamente.
- Manual: preparação do OpenSSH no Windows e a alternativa do agente (sem WinRM nem portas de entrada).

## 1.37.20261122 — Ligação WinRM/SSH do motor Ansible
- Erro «ssl: auth method ssl requires a username» (UNREACHABLE): faltava utilizador no ativo. A consola valida agora **antes de criar a tarefa** o que falta (utilizador, palavra-passe no Windows, token de API nos FortiGate/Palo Alto) e diz como corrigir.
- WinRM: NTLM sobre HTTPS por omissão, com o transporte (NTLM/Basic/CredSSP) e a validação do certificado configuráveis na credencial.
- O detalhe de cada trabalho explica em português os erros de ligação mais comuns (credenciais, certificado, rede/WinRM, SSH, sudo, coleções).

## 1.36.20261122 — Ansible deixava de arrancar com o utilizador do serviço
- **Causa real do «faltam coleções» e da versão vazia:** o utilizador do serviço (`omxpatch`) tem a «home» em `/opt/omxpatch` (só de leitura) e o Ansible recusava-se a arrancar («Unable to create local directories ~/.ansible/tmp»), nem `--version` funcionava. Qualquer tarefa Ansible falharia. O motor passa a usar `ANSIBLE_HOME` (e temporários e controlo SSH) na pasta de dados do próprio serviço.
- O diagnóstico já não confunde «a listagem de coleções falhou» com «coleções em falta» e mostra o erro quando o `ansible-playbook` existe mas não executa.

## 1.35.20261115 — Ansible: diagnóstico e correção
- «O Ansible não está disponível» passa a dizer **porquê** (servidor Windows, desativado na configuração, `ansible-playbook` não instalado, coleções em falta) e o comando exato que resolve, em Sistema e em Motor Ansible.
- Novo comando `omxpatch ansible-doctor [--fix --wheels … --collections …]`: diagnostica e instala o ansible-core, o WinRM e as coleções, e ativa o Ansible na configuração (sem tocar na base de dados nem criar pastas; seguro como root). `install.sh` e `update.sh` usam-no.
- Pacote Ubuntu: wheels também para Python 3.14 (Ubuntu 26.04) e coleções Ansible incluídas quando compilado com acesso ao Galaxy (instalação 100 % offline).

## 1.34.20261115 — Instaladores compiláveis nos SO de origem
- Novos construtores nativos: `packaging/build/linux/build.sh` (`.tar.gz`, `.deb` do servidor e do agente, `.rpm` do agente), `packaging/build/windows/build.ps1` (`.zip` e `.exe` Inno Setup do servidor, do servidor 2012 R2 e do agente) e `packaging/build/macos/build.sh` (`.pkg` do agente, com assinatura/notarização opcionais).
- Workflow `installers.yml`: compila cada instalador no seu SO, testa-os (instala o agente `.deb`/`.pkg`/`.exe`), junta tudo e pode criar uma Release ou guardar os ficheiros em `releases/`.
- Agente: inscrição automática por ficheiro (`enroll.env`) em Linux, macOS e Windows (MDM/GPO); novo `Install-OMXPatchAgent.ps1`.
- `build_installers.sh` aceita alvos (`ubuntu windows windows2012r2 kit agent`).

## 1.33.20261114 — CI
- Teste do `update.sh` compatível com Python 3.9.

## 1.32.20261114 — Ansible instalado e ativo por omissão
- Sistema mostrava «ansible-playbook não encontrado»: o Ansible só era instalado com `--with-ansible`, e mesmo instalado o serviço não o encontrava (o venv não está no PATH do systemd).
- `install.sh` instala agora o Ansible por omissão (wheels incluídos no pacote, offline; coleções do Galaxy se houver rede); `--no-ansible` para o saltar.
- `update.sh` instala o Ansible se faltar e ativa-o na configuração (`[ansible] enabled/playbook`).
- O servidor encontra o `ansible-playbook` também na pasta do próprio ambiente virtual; a mensagem do menu Sistema indica o comando de correção.

## 1.31.20261114 — FortiGate com Ansible antigo
- Avaliação de rede: as versões antigas do Ansible (2.15, habitual nas distribuições) entregam a resposta JSON do FortiGate já convertida em estrutura e a versão ficava vazia; o leitor aceita agora texto ou estrutura. Detetado pelo CI em Python 3.9.

## 1.30.20261114 — CI verde
- Testes compatíveis com Python 3.9; verificação de sintaxe cobre também os papéis (`roles/`); o teste real do inventário Linux só corre com a colecção `community.general` instalada.

## 1.29.20261114 — Correções do CI
- Agente: a consola do Windows (cp1252) fazia falhar a impressão do relatório de validação; a saída passa a tolerar caracteres não representáveis.
- Removidas duas importações não usadas (ruff).
- Testes: o agente nunca escreve em `/etc/omxpatch-agent` durante os testes; a verificação de sintaxe dos playbooks usa colecções simuladas; os testes que precisam de root só correm como root.

## 1.28.20261113 — Motor Ansible: atualização completa, CyberArk e equipamentos de rede
- **Motor Ansible sem agente** (menu «Motor Ansible»): atualiza o sistema operativo **e todo o software** em Windows (Windows Update, winget, Chocolatey), Linux (apt, dnf/yum, zypper, snap, flatpak) e macOS (softwareupdate, Homebrew, Mac App Store). Fluxo avaliar (só leitura) → OK do administrador → aplicar (avaliação das últimas 24 h obrigatória). As avaliações alimentam «Atualizações disponíveis».
- **CyberArk**: Vault, CPM, PSM (Windows) e PSMP (Linux) com pré-verificações, SHA-256 do pacote, cópia de segurança, ordem Vault → CPM → PSM → PSMP imposta, versão final confirmada e reposição dos serviços em caso de falha. O comando de atualização dos componentes Windows é fornecido pelo administrador (a validar em laboratório).
- **Switches, routers e firewalls** (Check Point, FortiGate, Palo Alto, Cisco IOS/NX-OS, Juniper, Arista): avaliação só de leitura, política de versões editável («Avaliação de rede»), versões disponíveis lidas do FortiGate/Palo Alto e cruzamento com CVE.
- Credenciais cifradas do motor (palavra-passe, chave SSH, token de API); ativos com plataforma de rede, componente CyberArk e credencial.
- Testes: playbooks verificados na sintaxe, Linux real no próprio servidor, macOS com executáveis simulados, e Windows/CyberArk/rede contra módulos, APIs e comandos simulados. Sem testes em equipamentos reais.
- Corrigido: nos testes, a criação das etapas CyberArk encadeava as dependências todas; agora cada etapa depende só da anterior.

## 1.27.20261109 — Windows Update: resolução definitiva
- O WUA deixa de pedir URL de transferência (inúteis: o Windows instala pelo Windows Update); a resposta passa de centenas de KB para poucos KB e cada atualização é lida de forma isolada.
- Depois de uma atualização do agente, a descoberta repete-se logo (no agente e por pedido da consola ao detetar a nova versão): deixam de ficar erros de versões anteriores no diagnóstico.

## 1.26.20261109 — Atualização do agente a partir da consola
- Corrigido: depois de atualizar, o agente relançava-se como `python …/__main__.py`, que falhava na importação relativa e deixava o agente desligado (sobretudo no Windows). Passa a relançar com `python -m omxpatch_agent` e o `__main__.py` também funciona como script (cobre agentes antigos a atualizar).
- «Atualizar agente» na consola faz mesmo a atualização (descarga, verificação, autoteste, troca) e reporta o resultado verdadeiro, incluindo falhas; sem pacote assinado publicado diz-o.
- A oferta de atualização é sempre publicada; `AGENT_AUTO_UPDATE` só controla a atualização automática (a manual da consola funciona na mesma).
- Atenção: agentes anteriores à 1.20 não têm comandos da consola; nestes a atualização automática relança o agente de forma errada no Windows — reinicie-os uma vez (`schtasks /Run /TN OMXPatchAgent`) ou reinstale.

## 1.25.20261109 — Versão instalada visível
- Consola: versão no topo e no rodapé; Sistema mostra «atualizada de X em data» e o histórico de versões (`<dados>/version.json`); `/healthz` devolve a versão em execução; Agentes mostra a versão da consola e marca os agentes desatualizados.
- Scripts de instalação e de atualização (Ubuntu e Windows) mostram a versão instalada antes/depois e confirmam a versão em execução na consola.

## 1.24.20261109 — Windows Update: causa real do erro
- Causa: a saída do PowerShell com centenas de atualizações (URL assinados muito longos) excedia o limite de 30 000 caracteres do agente e chegava truncada. O resultado vai agora por ficheiro (sem limite) e só se guarda o primeiro URL de cada atualização (os com mais de 1000 caracteres são ignorados: o Windows instala pelo próprio Windows Update).

## 1.23.20261109 — Windows Update por ficheiro
- O resultado do WUA volta por um ficheiro temporário UTF-8 (não pela saída padrão do PowerShell); em caso de falha o erro mostra o início do conteúdo recebido para diagnóstico.

## 1.22.20261109 — Agentes sem duplicados
- Reinstalar um agente reutiliza a mesma entrada (chave nova, histórico mantido) em vez de criar uma duplicada.
- Eliminar um agente já não dá erro interno (o histórico de descobertas fica, sem agente; os registos do agente saem).
- Novo botão «Eliminar revogados» em Agentes para limpar as entradas antigas.

## 1.21.20261109 — Correção do Windows Update e menu
- WUA: o JSON é extraído entre marcadores, ignorando o ruído do PowerShell (CLIXML); erros do PowerShell passam a ser mostrados em vez de «JSONDecodeError».
- Menu: «Organização» (definições do tenant atual) e «Tenants» (lista, super-administrador).

## 1.20.20261109 — Operação remota e registos dos agentes
- Página de detalhe do agente: registos de operação, auditoria e depuração (filtros, CSV), estado reportado, comandos recentes.
- Ações a partir da consola: depuração completa com validade, reiniciar, atualizar e pedir registos (tarefas assinadas; contacto de 5 em 5 min).
- O agente desliga-se (desativa o serviço) se não contactar a consola durante 2 h; recuo progressivo; eventos guardados localmente e reenviados.
- Todos os parâmetros editáveis em Sistema → Configuração: intervalo, tempo até desligar, depuração, envio/nível/retenção de registos.

## 1.19.20261109 — Windows Update (WUA) mais robusto
- O PowerShell do agente passa a usar `-EncodedCommand` (sem problemas de aspas/acentos) e saída UTF-8.
- A falha do WUA devolve o código HRESULT e uma explicação (rede/WSUS, acesso negado, serviço parado…), visível no Histórico de descobertas.

## 1.18.20261109 — Diagnóstico das atualizações
- Atualizações: painel «Diagnóstico por agente» (agente antigo, sem contacto, sem descoberta, origens com erro) e comando `omxpatch-agent updates [--send]` para diagnosticar e enviar a descoberta a partir do equipamento.

## 1.17.20261109 — Scripts de atualização
- Novos `update.sh` (Ubuntu) e `Update-OMXPatch.ps1`/`Atualizar.cmd` (Windows e 2012 R2): atualizam uma instalação existente, fazem cópia da configuração, forçam a reinstalação se a versão não mudar, reiniciam os serviços e verificam a versão final.

## 1.16.20261109 — Correção da atualização por cima de instalação existente
- Os instaladores Ubuntu e Windows usam `pip install --upgrade`: antes, numa máquina com uma versão antiga já instalada (ex.: 1.2), o pip considerava o OMXPatch «já satisfeito» e mantinha a versão antiga apesar de o pacote ser mais recente.

## 1.15.20261109 — Tenants em toda a interface
- Todas as referências visíveis a «organização» (menu, seletor, títulos, tabelas) passam a **Tenant**.

## 1.14.20261109 — Menu Tenants
- O menu e as páginas «Organizações» passam a **Tenants**, alinhado com o OMXVuln.

## 1.13.20261108 — Manuais de Administração e de Utilização
- **Manual de Utilização** e **Manual de Administração** (Markdown, Word e PDF, com capturas de ecrã) e **Referência técnica** gerada a partir do código (`docs/`).
- CI: o relatório de validação em Windows/macOS reais passa a aparecer no registo; teste do agente deixa de depender do sistema operativo.

## 1.12.20261108 — Validação em Windows e macOS reais
- Comando `python -m omxpatch_agent validate` (níveis `read` e `lab`, isolamento opcional) com relatório Markdown/JSON e redação de dados.
- Kit `omxpatch-validation-kit` (scripts Windows/macOS + checklist de laboratório) e job de CI `real-os-validation` em *runners* reais.
- Corrigido o CI dos testes em Windows/macOS (instalação com hashes).

## 1.11.20261108 — Fluxo Descoberta → Simulação → Remediação
- Contexto do ativo recolhido pelo agente (processos, escutas, firewall, acessos); **simulação de exposição** e **prioridade por perda esperada** no servidor.
- **Isolamento preventivo** do ativo; **linha de base** (gold images) com desvio e exportação; boas práticas `ssh_hardening` e `windows_hardening`.
- **Governação ITSM** (ServiceNow, Jira, Freshservice) para planos e controlos — **desativada por omissão**.

## 1.10.20261108 — Descoberta de atualizações instaláveis
- Descoberta nos agentes (apt, dnf/yum, zypper, Windows Update, winget, Chocolatey, softwareupdate, brew) com envio confirmado e reenvio garantido; descarga proativa verificada (SHA-256, anti-SSRF); simulação e remediação a partir do servidor.

## 1.9 / 1.8 — Pacotes reconstruídos; Centro de comando
- Dashboard gráfico consolidado com ações rápidas de simulação e remediação (sempre com OK).

## 1.7.20261108 — Endurecimento
- Rotação do thumbprint do certificado dos agentes, tarefas e pacote **assinados** (Ed25519), atualização automática do agente, limitação de pedidos, migrações versionadas, cópias e retenção, versões fixas com hashes, CI multi-SO.

## 1.6.20261108 — Capacidade, configuração e agentes multi-Python
- Análise de carga e escalabilidade, alteração de configuração com reinício controlado, agente em Python 3.8–3.13 e comunicação **só por IP + thumbprint**.

## 1.5.20261108 — Integração OMXVuln
- Importação de ativos e vulnerabilidades com simulação prévia.

## 1.4.20261108 — Windows Server 2012 R2
- Instalador próprio (Python 3.11, verificações prévias).

## 1.3 / 1.2 / 1.1 — Instaladores, Windows e boas práticas
- Python/pip incluídos nos instaladores; instalação robusta do Python no Windows e BOM nos `.ps1`; boas práticas (TLS 1.2/1.3 em IIS, Apache, nginx) e planos de operações com simulação e OK; origens de atualização Windows e simulação prévia de patches.

## 1.0 — Base
- Centro de comando multi-organização (porta 4434) e agentes (porta 4444) com dois certificados autoassinados; 15 módulos (inventário/CMDB, inteligência, exposição multi-vendor, risco dinâmico, patching, anéis, controlos compensatórios, IA, validação em ciclo fechado, integrações, conformidade, painel executivo, BAS, remediação autónoma); Ansible; instaladores Ubuntu e Windows.
