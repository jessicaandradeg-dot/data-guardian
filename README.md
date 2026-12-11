# data-guardian

Protótipo educacional de monitoramento de acessos a uma base de saúde fictícia. O projeto gera logs sintéticos, pseudonimiza usuário e IP e encadeia agentes para detectar anomalias, estimar risco, gerar alertas segmentados e sugerir mitigação.

> **Escopo e limites:** use somente os dados sintéticos gerados pelo projeto. Este protótipo não demonstra conformidade com a LGPD, não foi validado em produção e não deve tomar decisões de bloqueio automaticamente.

## Problema e objetivo

Acesso fora do horário esperado, exportações volumosas, tentativas de elevação de privilégio, consultas fora do escopo de um papel, rajadas de consultas e mudanças de padrão podem merecer investigação. O `data-guardian` simula esses casos e organiza sinais para revisão humana. Um alerta não confirma incidente, intenção ou impacto.

## Arquitetura

```mermaid
flowchart LR
    A[Gerador sintético] --> B[CSV sintético]
    B --> C[Pseudonimização HMAC de usuário e IP]
    C --> D[DetectorAgent<br/>Isolation Forest, z-score e regras]
    D --> E[RiskAgent<br/>Random Forest calibrada e SHAP]
    E --> F[AlertAgent<br/>segurança, encarregado e gestão]
    E --> G[MitigationAgent<br/>catálogo offline, revisão humana]
    C --> H[Monitoramento diário<br/>PSI e métricas]
    H --> D
```

O monitoramento e a orquestração recebem eventos já pseudonimizados. O detector rejeita IDs que não tenham o formato HMAC esperado. O modelo de risco usa score do detector, papel, sensibilidade da tabela, volume e contexto da operação. Os identificadores não são features do classificador.

## Estrutura atual

```text
src/
  agents/
    alert.py
    detector.py
    mitigation.py
    risk.py
  data/
    generate.py
  monitoring/
    continuous.py
  privacy/
    pseudonymize.py
  orchestrator.py
tests/
  test_pipeline.py
requirements.txt
requirements-dev.txt
```

## Ambiente no Windows / PowerShell

Crie um ambiente virtual com Python 3.11 ou superior. Troque `3.11` pela versão instalada, se necessário:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

`requirements-dev.txt` inclui as dependências principais e o pytest. Se a ativação do ambiente for bloqueada pela política local do PowerShell, use o executável `.venv\Scripts\python.exe` diretamente em cada comando.

## Gerar e pseudonimizar dados

O gerador produz 50.000 eventos por padrão. Os endereços IP vêm de faixas reservadas para documentação; nomes de usuário, horários e atividades são artificiais.

```powershell
& '.\.venv\Scripts\python.exe' src\data\generate.py --rows 50000 --seed 42 --output data\synthetic_access_logs.csv
```

Crie um segredo aleatório para a pseudonimização. Ele fica apenas na sessão atual do PowerShell; não o inclua no código ou em arquivos versionados:

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$env:DATA_GUARDIAN_SALT = [Convert]::ToBase64String($bytes)
$rng.Dispose()
```

Gere uma cópia pseudonimizada antes de treinar ou executar os agentes:

```powershell
& '.\.venv\Scripts\python.exe' src\privacy\pseudonymize.py --input data\synthetic_access_logs.csv --output data\pseudonymized_access_logs.csv
```

O pseudônimo é estável para a mesma chave e entrada. Isso é **pseudonimização**, não anonimização: quem tiver a chave e os dados de origem pode relacionar registros. Não reutilize o segredo de teste em outros ambientes.

## Executar o pipeline

Os agentes são classes Python; ainda não há CLI ou interface web para o pipeline. Exemplo mínimo de treinamento com os primeiros 80% dos eventos e execução sobre os 20% finais:

```python
import csv
from pathlib import Path

from src.orchestrator import DataGuardianOrchestrator

with Path("data/pseudonymized_access_logs.csv").open(
    encoding="utf-8",
    newline="",
) as file:
    events = list(csv.DictReader(file))

split = int(len(events) * 0.8)
orchestrator = DataGuardianOrchestrator()
orchestrator.fit(events[:split])
results = orchestrator.run(events[split:])
print(f"Eventos processados: {len(results)}")
```

Para essa demonstração, `fit()` usa `anomaly_type`, o rótulo conhecido do conjunto sintético, para treinar o classificador e selecionar eventos normais para o baseline do detector. Esse atalho é específico do experimento; não representa um fluxo de treinamento validado para dados operacionais.

## Testes

```powershell
& '.\.venv\Scripts\python.exe' -m pytest -q
```

Os testes cobrem pseudonimização, regras dos agentes, probabilidades calibradas, explicações SHAP, ausência de identificadores nos alertas, valores ausentes, ruído, tentativa de evasão, limiares e PSI. Há métricas por tipo de anomalia com intervalos bootstrap no conjunto de testes; os resultados detalhados serão documentados separadamente.

## Resultados disponíveis

Na validação local atual, **15 testes passaram**. Também foram executados testes funcionais com lotes sintéticos para o detector, o orquestrador e o monitoramento. Isso verifica o funcionamento do código, não sua eficácia em dados reais. Não há resultados de produção nem alegações de precisão, recall ou benefício operacional.

## Limitações e riscos

- Os padrões, anomalias e rótulos são artificiais; podem não representar acessos reais ou todos os cenários relevantes.
- Os limiares, a sensibilidade das tabelas e o mapeamento de risco são demonstrativos e exigem revisão especializada antes de qualquer uso fora deste exercício.
- Precision, recall, F1 e PR-AUC dependem dos rótulos e da distribuição sintéticos; não garantem desempenho futuro. PSI também depende de janelas, bins e limiares escolhidos.
- Uma mudança estatística pode ser legítima; alertas e recomendações precisam de contexto e revisão humana.
- A pseudonimização não elimina todos os riscos de reidentificação. A chave deve ser protegida e rotacionada conforme uma política definida.
- A integração opcional com Claude foi adiada. O modo atual funciona offline e não envia dados a um LLM.
- O projeto não oferece garantia de conformidade legal, segurança operacional ou disponibilidade.
