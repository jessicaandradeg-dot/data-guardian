# Modelo de ameaças

## Escopo

Este documento descreve riscos do protótipo `data-guardian`, que processa exclusivamente logs sintéticos de uma base de saúde fictícia. O modelo não constitui avaliação de segurança, análise jurídica ou evidência de conformidade com a LGPD.

### Ativos

- CSVs sintéticos de entrada e saída;
- segredo `DATA_GUARDIAN_SALT` usado na pseudonimização;
- modelos ajustados, resultados de risco, alertas e recomendações;
- código, configuração e dependências do ambiente local.

### Limites de confiança

1. **Geração:** `src/data/generate.py` produz identificadores artificiais e IPs de faixas reservadas para documentação.
2. **Pseudonimização:** `src/privacy/pseudonymize.py` troca usuário e IP por HMAC-SHA256 antes da modelagem. O arquivo original não é sobrescrito.
3. **Agentes:** o detector e o classificador exigem identificadores no formato hexadecimal de 64 caracteres. Essa verificação de formato não prova que o valor foi de fato produzido pelo pseudonimizador.
4. **Saída:** os agentes geram alertas e recomendações informativas; nenhuma ação de bloqueio é executada.
5. **Serviços externos:** a integração com Claude foi adiada. O protótipo atual não envia dados a um LLM.

## Ameaças, controles e riscos residuais

| Ameaça | Controle atual | Limite ou risco residual |
|---|---|---|
| Uso acidental de identificadores não pseudonimizados na modelagem | `DetectorAgent` e `RiskAgent` recusam valores de usuário/IP fora do formato HMAC esperado. | Uma string hexadecimal de 64 caracteres pode ser fornecida sem ter sido pseudonimizada; o formato não comprova a origem. |
| Correlação de registros pseudonimizados | HMAC-SHA256 com chave secreta e separação por namespace (`user_id`/`ip_address`). | Pseudônimos são estáveis para a mesma chave e entrada. A chave, combinada com os dados de origem, permite correlação; isso não é anonimização. |
| Exposição ou reutilização do segredo | `DATA_GUARDIAN_SALT` é obrigatório, não tem valor padrão no código e não deve ser versionado. | Não há cofre de segredos, rotação automatizada, controle de acesso ou plano de recuperação implementado. O segredo precisa ter entropia adequada e ser protegido fora do protótipo. |
| Vazamento de usuário/IP em mensagens | Alertas e recomendações não incluem esses campos; as features dos classificadores não usam os identificadores. | Não há auditoria automatizada de todos os caminhos de saída nem de futuras alterações. |
| Envio indevido de dados a um LLM | A integração com Claude não está implementada; o modo atual é offline. | Uma integração futura precisará de revisão própria, lista permitida de campos, mascaramento verificável, consentimento organizacional e avaliação dos termos do serviço. |
| Acesso fora do papel, exportação em massa ou elevação de privilégio | Regras determinísticas, Isolation Forest, z-score e classificação supervisionada geram sinais e níveis de risco. | Regras e rótulos são demonstrativos; podem existir falsos positivos e falsos negativos, e os dados de treino são artificiais. |
| Evasão por mudança de comportamento | O monitoramento calcula PSI e compara métricas com uma referência. | PSI depende de variáveis, bins, janela e limiar. Uma mudança não prova abuso, e uma distribuição estável não prova segurança. |
| Recomendação incorreta ou ação excessiva | O catálogo apenas recomenda; toda recomendação marca revisão humana obrigatória. | Não há workflow de aprovação, segregação de funções ou integração com controles de acesso. Não automatizar bloqueios com base neste protótipo. |
| Falsificação ou alteração de CSVs | O gerador usa semente fixa e a pseudonimização escreve uma cópia. | Não há assinatura, controle de integridade, versionamento de datasets ou validação de origem para arquivos de entrada. |
| Dependência comprometida ou incompatível | Dependências declaradas em `requirements.txt` e `requirements-dev.txt`. | Não há lockfile, verificação de proveniência, análise automatizada de vulnerabilidades ou processo formal de atualização. |
| Falta de rastreabilidade | Resultados mantêm `event_id` e identificam agentes na sequência do pipeline. | **Log de auditoria de quem/qual agente acessou o quê ainda não foi implementado.** `event_id` não substitui trilha de auditoria. |

## Controles operacionais recomendados

- Gerar somente dados fictícios; não importar logs reais ou dados pessoais neste exercício.
- Manter `DATA_GUARDIAN_SALT` fora do repositório, limitar seu acesso e não reutilizar uma chave de teste em outros ambientes.
- Tratar CSVs pseudonimizados como dados correlacionáveis; removê-los quando não forem mais necessários.
- Não versionar arquivos CSV gerados. O `.gitignore` deve ser revisado para cobrir esses artefatos antes da publicação.
- Revisar alertas, scores, explicações SHAP e recomendações com uma pessoa responsável; não interpretar scores como conclusão legal ou confirmação de incidente.
- Antes de qualquer uso além da demonstração, realizar avaliação de segurança, privacidade, qualidade dos dados, governança, desempenho e impacto com especialistas competentes.

## Fora de escopo

Este protótipo não implementa autenticação ou autorização de operadores, armazenamento seguro de modelos, trilha de auditoria, gestão de retenção, resposta a incidentes, implantação protegida, disponibilidade, monitoramento de acesso à chave ou análise jurídica. A geração sintética e os testes locais não demonstram eficácia, segurança operacional ou conformidade legal.
