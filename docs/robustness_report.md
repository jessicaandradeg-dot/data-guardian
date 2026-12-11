# Relatório de robustez e avaliação sintética

## Escopo e protocolo

Esta avaliação usa exclusivamente dados artificiais de `src/data/generate.py`, com `seed=42` e 50.000 eventos. Os IDs foram pseudonimizados antes da modelagem. A divisão é temporal: os primeiros 35.000 eventos para treino e baseline; os últimos 15.000 para teste. O detector foi ajustado nos 33.281 eventos normais da janela de treino.

As métricas por classe são one-vs-rest. Precision, recall e F1 usam a decisão combinada do detector (`is_anomaly`, que considera Isolation Forest, z-score e regras). PR-AUC usa somente o score contínuo de Isolation Forest (`anomaly_score`), sem incorporar os rótulos das regras. Assim, PR-AUC não mede a saída combinada.

Os intervalos são percentis de 95% de 200 reamostragens bootstrap de eventos, usando semente `2026`. Devido ao número limitado de reamostragens, os intervalos são exploratórios. O segredo HMAC foi aleatório e temporário; ele não é necessário para reproduzir as métricas, pois IDs não são features e os grupos por usuário permanecem estáveis dentro da execução.

## Métricas por tipo de anomalia

Valores pontuais e intervalos bootstrap `[IC95%]`, arredondados a três casas:

| Tipo | Suporte no teste | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| `off_hours` | 129 | 0,032 [0,026–0,037] | 0,891 [0,832–0,937] | 0,061 [0,050–0,071] |
| `bulk_export` | 137 | 0,038 [0,031–0,044] | 1,000 [1,000–1,000] | 0,073 [0,059–0,084] |
| `privilege_escalation` | 74 | 0,020 [0,016–0,025] | 1,000 [1,000–1,000] | 0,040 [0,031–0,048] |
| `unauthorized_table` | 131 | 0,036 [0,031–0,042] | 1,000 [1,000–1,000] | 0,069 [0,060–0,080] |
| `query_burst` | 60 | 0,016 [0,013–0,020] | 1,000 [1,000–1,000] | 0,032 [0,025–0,039] |
| `behavior_drift` | 2.387 | 0,656 [0,641–0,671] | 1,000 [1,000–1,000] | 0,792 [0,781–0,803] |

| Tipo | PR-AUC do score Isolation Forest [IC95%] |
|---|---:|
| `off_hours` | 0,024 [0,021–0,031] |
| `bulk_export` | 0,009 [0,007–0,011] |
| `privilege_escalation` | 0,272 [0,200–0,382] |
| `unauthorized_table` | 0,012 [0,007–0,029] |
| `query_burst` | 0,004 [0,003–0,005] |
| `behavior_drift` | 0,139 [0,133–0,144] |

## Interpretação

- O recall elevado de várias classes vem de regras determinísticas criadas para reconhecer precisamente os padrões injetados; não demonstra generalização para ataques ou dados reais.
- A baixa precision por classe mostra que a decisão combinada marca muitos eventos que não pertencem àquela classe específica. O alerta exige triagem e contexto.
- O suporte varia bastante entre classes, especialmente por causa do drift sintético no último período. Comparações entre classes são limitadas.
- O padrão de drift foi definido pelo próprio gerador e é facilmente reconhecível por features e regras específicas. O resultado de `behavior_drift` é, portanto, particularmente dependente da construção dos dados.
- A PR-AUC de Isolation Forest não inclui regras ou z-score; por isso, pode ser baixa mesmo quando uma regra identifica a classe com recall alto.

## Robustez funcional

O conjunto atual de testes contém **15 casos aprovados**. Inclui:

- rejeição de identificadores fora do formato pseudonimizado e de campos obrigatórios ausentes;
- perturbação de volume, evento fora do horário esperado disfarçado como operação normal e comparação de limiares z-score;
- probabilidades calibradas e contribuições SHAP;
- verificação de que mensagens e recomendações não reproduzem usuário/IP;
- teste de PSI estável e deslocado;
- métricas por classe com intervalos bootstrap.

Esses casos verificam contratos e comportamento sobre cenários sintéticos específicos. Não são uma campanha de fuzzing, avaliação adversarial abrangente ou certificação de robustez.

## Monitoramento e limites

O módulo `src/monitoring/continuous.py` processa janelas diárias, calcula PSI para features numéricas e categóricas e compara F1 com uma referência. O teste funcional executado com amostra reduzida cobriu 60 janelas; os valores dessa amostra não são usados como estimativa de desempenho. Não foi publicada uma série quantitativa de degradação ao longo do tempo.

Resultados dependem da semente, do split, dos limiares, das regras, do baseline, da definição das classes e dos bins. Não há validação externa, revisão independente, rótulos de dados reais ou evidência de conformidade legal. Estes números descrevem apenas uma execução reproduzível do exercício sintético.
