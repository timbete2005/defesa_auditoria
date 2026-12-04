# Desafio 1: Análise Defensiva contra Ataques de Força Bruta e Password Spraying Elivan

> **Projeto Educacional — Bootcamp Santander Cibersegurança (DIO)**  
> **Nota de Escopo:** Este repositório documenta os conceitos de risco de autenticação, arquitetura de laboratório isolado e controles defensivos/preventivos contra força bruta e *password spraying*. Scripts ou comandos ofensivos de ataque automatizado não são incluídos; o foco é análise de superfície de ataque e mitigação.

---

## 1. Objetivos do Projeto
- Compreender como falhas de autenticação e políticas fracas de senha expõem serviços comuns (FTP, formulários Web e SMB).
- Estruturar o conceito de isolamento em laboratório controlado (rede *Host-Only* entre máquinas virtuais).
- Implementar e validar mecanismos de defesa, detecção e endurecimento (*hardening*).

---

## 2. Cenários Analisados e Superfícies de Risco

| Serviço | Risco Principal | Categoria de Alto Nível | Impacto na Tríade CIA |
| :--- | :--- | :--- | :--- |
| **FTP** | Credenciais trafegadas em texto claro e ausência de limite de tentativas | Acesso a Credenciais (*Credential Access*) / Acesso Inicial | Confidencialidade e Integridade |
| **Aplicação Web (Login)** | Ausência de *rate limiting*, CAPTCHA ou bloqueio progressivo em formulários | Acesso a Credenciais (*Credential Access*) | Confidencialidade e Disponibilidade |
| **SMB** | Reuso de senhas comuns (*password spraying*) e exposição de contas válidas | Acesso a Credenciais / Movimento Lateral | Confidencialidade, Integridade e Disponibilidade |

---

## 3. Arquitetura Conceitual de Laboratório Isolado
Para estudos seguros de auditoria e validação de controles defensivos:
- **Segmentação:** Utilizar adaptador de rede interna ou *Host-Only* no hipervisor (sem ponte com a rede externa/internet).
- **Monitoramento:** Centralizar logs de autenticação (ex.: `/var/log/auth.log`, logs HTTP e auditoria de eventos) para observar padrões de falhas repetidas.

---

## 4. Medidas de Mitigação e Hardening

1. **Política de Senhas e MFA:** Exigir senhas longas e únicas (evitando senhas previsíveis) e habilitar Autenticação Multifator (MFA) sempre que suportado.
2. **Controle de Tentativas (*Rate Limiting* e Lockout):**
   - Aplicar bloqueio temporário progressivo após falhas consecutivas (ex.: Fail2ban ou middleware de *rate limit* na aplicação Web).
   - Monitorar tentativas distribuídas de baixa frequência por conta (*password spraying*).
3. **Substituição de Protocolos Legados:**
   - Desabilitar FTP em texto claro e migrar para **SFTP** ou **SCP** com autenticação por chave SSH.
4. **Hardening de SMB:**
   - Restringir acesso por firewall apenas a sub-redes autorizadas, desativar SMBv1, exigir assinatura SMB e limitar enumeração anônima.
5. **Detecção e Telemetria:**
   - Configurar alertas no SIEM para picos de falhas de logon em janelas curtas de tempo ou múltiplas contas testadas a partir de uma única origem.

---

## 5. Artefato Defensivo Incluído
O script [`defesa_auditoria.py`](./defesa_auditoria.py) demonstra práticas defensivas em Python:
- Avaliação básica de robustez de políticas de senha.
- Armazenamento seguro de credenciais com *salt* aleatório e PBKDF2-HMAC-SHA256.
- Simulação de controle de bloqueio temporário (*rate limiting / lockout*) contra tentativas consecutivas inválidas.

### Como executar
```bash
python defesa_auditoria.py
```

