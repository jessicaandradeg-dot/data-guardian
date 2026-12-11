# Model card — data-guardian

## Resumo

`data-guardian` é um protótipo educacional para demonstrar detecção de anomalias e classificação de risco em eventos sintéticos de acesso. Não foi treinado ou avaliado com logs reais, não está validado para operação e não deve ser usado para decisões automáticas.

## Uso pretendido

- Aprendizado e demonstração de técnicas de ML aplicadas a logs fictícios.
- Comparação exploratória entre Isolation Forest, z-score e regras determinísticas.
- Exercício de integração entre classificação de risco, alertas, explicações SHAP e monitoramento PSI.

## Usos não pretendidos

- Monitorar ambientes reais ou dados pessoais.
- Confirmar incidente, intenção, dano, violação ou obrigação legal.
- Bloquear usuários, revogar permissões ou executar outras ações sem aprovação humana.
- Afirmar conformidade com a LGPD ou desempenho em produção.

## Dados

Os dados são gerados por `src/data/generate.py` com semente configurável. O esquema contém ID sintético do evento, usuário sintético, papel, horário, tabela fictícia, volume, IP de faixa reservada para documentação, operação, indicador de exportação e rótulo sintético de anomalia.

O gerador injeta seis classes conhecidas: `off_hours`, `bulk_export`, `privilege_escalation`, `unauthorized_table`, `query_burst` e `behavior_drift`. No último quinto da sequência, eventos de analistas têm um padrão sintético alterado. As proporções, regras de acesso e sensibilidades das tabelas são escolhas didáticas, não observações empíricas.

Antes de modelar, `src/privacy/pseudonymize.py` transforma usuário e IP usando HMAC-SHA256 com `DATA_GUARDIAN_SALT`. A chave deve ser mantida fora do repositório. Pseudônimos estáveis continuam permitindo correlação; portanto, não são dados anônimos.

## Modelos e features

### Detector

- Isolation Forest com `contamination=0.05` e semente fixa por padrão.
- Baseline comparativo de z-score do volume de registros.
- Regras para horário, exportação em massa, concessão de privilégio, tabela fora do papel, rajada por usuário e mudança sintética de padrão.
- Features numéricas derivadas de volume, horário, operação, tabela e papel; usuário e IP não são features do modelo.

O limiar de z-score padrão é 3.0. O resultado final marca anomalia se Isolation Forest, baseline ou ao menos uma regra sinalizar o evento. Essa combinação aumenta a sensibilidade a regras explícitas, mas não representa um limiar otimizado.

### Classificador de risco

- Random Forest com pesos balanceados por classe.
- Calibração sigmoid com validação cruzada; o número de folds é limitado pela classe de menor frequência.
- Classes didáticas: baixo, médio, alto e crítico, mapeadas a partir dos rótulos sintéticos.
- Features incluem score e flags do detector, z-score, papel, sensibilidade definida no código, volume logarítmico e contexto da operação.
- Explicações SHAP são calculadas sob demanda em uma floresta explicadora treinada separadamente com os mesmos dados. As contribuições explicam essa floresta, não são atribuições matematicamente exatas das probabilidades calibradas do ensemble.

## Métricas e avaliação

O conjunto de testes calcula precision, recall, F1 e PR-AUC por tipo de anomalia e usa bootstrap de eventos para intervalos percentis de 95%. Esse código é uma avaliação exploratória do dataset sintético; não equivale a uma avaliação externa ou temporal independente.

**Resultados numéricos de desempenho ainda não foram publicados.** A passagem dos testes verifica funcionamento e contratos do código, não qualidade preditiva. Valores agregados e intervalos devem ser registrados em `docs/robustness_report.md` após execução e revisão do protocolo.

## Riscos conhecidos

- Rótulos e padrões sintéticos podem simplificar excessivamente o problema e favorecer regras específicas do gerador.
- Classes raras, desequilíbrio, deriva, falsos positivos e falsos negativos afetam resultados.
- Um score calibrado depende da distribuição de treino e pode deixar de ser calibrado após mudanças.
- SHAP descreve o modelo explicador treinado; não prova causalidade nem correção da decisão.
- PSI depende de variáveis, bins, baseline e limiar; um alerta não prova comportamento malicioso.
- As prioridades e o mapeamento de risco são exemplos estáticos e exigem revisão humana.
- Não existe log de auditoria implementado no estado atual.

## Limitações e manutenção

Não há dados reais, avaliação de fairness, validação externa, revisão independente, monitoramento de segurança, processo de aprovação de modelos ou política implementada de retenção. Os limiares e o catálogo não são recomendações universais. Antes de qualquer evolução para dados reais, é necessária avaliação técnica, jurídica, de segurança e de governança por responsáveis qualificados.
