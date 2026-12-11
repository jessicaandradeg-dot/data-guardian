# Governança de dados

## Escopo e origem

Este projeto usa somente dados artificiais produzidos localmente por `src/data/generate.py`. Não há ingestão de fontes externas ou registros reais. Os dados simulam uma base de saúde fictícia; nomes de tabelas, papéis, volumes e operações são exemplos didáticos.

Fluxo atual:

1. O gerador cria CSV com IDs e IPs sintéticos.
2. `src/privacy/pseudonymize.py` grava outra cópia, aplicando HMAC-SHA256 a `user_id` e `ip_address`.
3. O detector e o classificador recebem a cópia pseudonimizada.
4. Os agentes produzem scores, alertas e recomendações para revisão humana.

O arquivo original do gerador não é sobrescrito. Os CSVs gerados são artefatos locais; não os versionar. Os resultados continuam artificiais e não representam indivíduos ou organizações.

## Dicionário de dados

| Campo | Tipo / valores | Finalidade | Classificação no exercício |
|---|---|---|---|
| `event_id` | Texto sintético, como `evt_000001` | Associar saídas ao evento de origem | Interno; identificador artificial |
| `timestamp` | ISO 8601 com fuso | Ordenar eventos e calcular horário | Metadado operacional |
| `user_id` | ID sintético; depois HMAC hexadecimal | Agrupar eventos por usuário fictício | Identificador sintético; pseudônimo correlacionável após transformação |
| `role` | `medico`, `analista`, `administrador`, `api_servico` | Contexto de autorização e modelo | Contexto de acesso |
| `table_name` | Tabela fictícia | Detectar acesso fora do papel e estimar sensibilidade | Varia por tabela; ver classificação abaixo |
| `record_count` | Inteiro não negativo | Volume de registros consultados/exportados | Metadado operacional |
| `ip_address` | IP sintético de faixa reservada; depois HMAC hexadecimal | Simular origem de conexão | Identificador sintético; pseudônimo correlacionável após transformação |
| `operation` | `read`, `write`, `delete`, `export`, `grant_privilege` | Contexto da ação | Metadado operacional |
| `is_export` | Booleano | Identificar exportações | Sinal de segurança |
| `anomaly_type` | Vazio ou uma das seis classes sintéticas | Treino supervisionado e avaliação | Rótulo artificial; não é diagnóstico de incidente |
| `anomaly_score`, `z_score` | Numéricos derivados | Detecção e classificação de risco | Saída de modelo |
| `risk_level` | Baixo, médio, alto ou crítico | Priorizar análise didática | Saída de modelo; não é decisão operacional |

### Sensibilidade demonstrativa das tabelas

- **Alta:** `pacientes`, `prescricoes`, `contas_usuarios`, `controle_acesso`.
- **Moderada:** `consultas`, `sinistros`, `logs_auditoria`.
- **Baixa:** `metricas_agregadas`.

Essa classificação é fixa no código para fins de demonstração e não constitui avaliação de dados reais. Tabelas desconhecidas recebem sensibilidade moderada no classificador; a regra de acesso ainda pode sinalizar se a tabela não estiver permitida para o papel.

## Qualidade e limitações

- A semente padrão do gerador é `42`; alterar a semente muda a amostra.
- As regras de papel/tabela, horários, volumes, proporções e rótulos são premissas sintéticas.
- O último quinto da sequência inclui um padrão artificial de drift para analistas.
- O CSV é validado parcialmente durante a leitura; campos obrigatórios ausentes ou inválidos devem causar erro, não ser completados silenciosamente.
- Não existe validação contra um dicionário institucional, sistema de origem, relógio real ou inventário de tabelas.
- O rótulo `anomaly_type` é usado no treinamento e na avaliação; a distribuição desse rótulo afeta diretamente as métricas.

## Pseudonimização e acesso

`DATA_GUARDIAN_SALT` é obrigatória para gerar pseudônimos e não deve ser gravada no código, no README ou no repositório. A pseudonimização usa namespace separado para usuário e IP; com a mesma chave e valor, o resultado é estável. Não é anonimização e não impede correlação entre arquivos processados com a mesma chave.

Os agentes de detecção e risco exigem o formato hexadecimal de 64 caracteres produzido pelo HMAC. Essa verificação reduz o risco de uso acidental de IDs sintéticos originais, mas não prova que o pseudônimo foi gerado pelo processo autorizado.

Não há controle de acesso de operadores nem log de auditoria de qual agente acessou qual evento implementado no estado atual. Isso permanece uma lacuna a ser resolvida antes de qualquer uso além do exercício.

## Retenção e descarte

Não há política automatizada de retenção ou descarte implementada. Por padrão:

- manter os CSVs gerados apenas enquanto forem necessários para o exercício;
- remover arquivos temporários e saídas locais ao concluir a análise;
- não armazenar chaves junto aos CSVs;
- não versionar CSVs, modelos treinados, segredos ou resultados que contenham identificadores de origem.

Prazos, responsáveis e método de descarte para um ambiente real dependeriam de avaliação específica e não são definidos por este protótipo.

## Responsabilidades propostas

- **Responsável pelo dataset do exercício:** manter a geração sintética e revisar premissas e rótulos.
- **Responsável técnico pelos modelos:** revisar features, limiares, calibração, deriva e métricas antes de compartilhar resultados.
- **Revisor humano de alertas:** verificar contexto e decidir próximos passos; não delegar decisões automáticas ao protótipo.
- **Responsável pelo repositório:** impedir publicação de segredos e CSVs gerados, revisar dependências e mudanças.

Esses papéis são propostas para o exercício; o projeto não implementa atribuição, autenticação ou segregação de responsabilidades.
