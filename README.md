# VulnManager 🛡️

Aplicação modular em Python para gestão de vulnerabilidades de segurança. O sistema importa scans do Nessus, correlaciona dados históricos e rastreia o ciclo de vida das vulnerabilidades (Open, Fixed, Reopened) de forma automática.

## 📋 Pré-requisitos

- Python 3.10+
- [uv](https://github.com/astral-sh/uv) (Gerenciador de pacotes e ambientes)

## 🚀 Instalação

1. **Instale as dependências:**
   ```bash
   uv sync
   ```

2. **Inicialize o Banco de Dados:**
   Este comando cria o arquivo `vuln_manager.db` e as tabelas necessárias.
   ```bash
   uv run python -m app.main init
   ```

---

## 💻 Como Utilizar

A aplicação funciona via linha de comando (CLI). Todos os comandos devem ser executados a partir da raiz do projeto.

### 1. Processar um Scan (Importação)
Este é o passo mais importante. O sistema lê o arquivo `.xlsx` do Nessus e atualiza o banco de dados.

⚠️ **IMPORTANTE:** Para manter o histórico de `First Seen` e `Last Seen` correto, você **deve** informar a data original em que o scan foi gerado usando a opção `--date`.

**Comando:**
```bash
# Sintaxe: --date YYYY-MM-DD
uv run python -m app.main process-scan Planner_SCAN_Nessus_30_12_25.xlsx --date 2024-12-30
```

**Comportamento do Sistema:**
- **Se informar a data:** O sistema usa essa data para registrar quando a vulnerabilidade foi vista pela primeira ou última vez.
- **Se NÃO informar a data:** O sistema usará a data de **hoje** (data da execução). Isso é útil apenas para scans feitos no mesmo dia, mas ruim para importação de histórico antigo.

### 2. Listar Vulnerabilidades
Exibe a tabela detalhada de vulnerabilidades.

**Comandos:**
```bash
# Listar as 20 mais recentes (padrão)
uv run python -m app.main list-vulns

# Filtrar apenas as que foram corrigidas
uv run python -m app.main list-vulns --status FIXED

# Filtrar por IP ou Host específico
uv run python -m app.main list-vulns --host 192.168.1.10

# Aumentar o limite de visualização
uv run python -m app.main list-vulns --limit 50
```

### 3. Ver Histórico de Importações
Mostra quais arquivos foram processados, a data de referência usada e o resumo estatístico (quantas novas, quantas corrigidas).

**Comando:**
```bash
uv run python -m app.main list-scans
```

### 4. Dashboard Geral (Stats)
Exibe uma visão rápida dos totais acumulados no banco de dados.

**Comando:**
```bash
uv run python -m app.main stats
```

---

## 📚 Entendendo a Lógica

### Ciclo de Vida da Vulnerabilidade
O sistema gerencia o status automaticamente com base na comparação entre o scan atual e o banco de dados:

1.  **OPEN (Nova):** Vulnerabilidade aparece no scan e não existe no banco.
    *   *First Seen:* Data do scan atual.
    *   *Last Seen:* Data do scan atual.
2.  **OPEN (Mantida):** Vulnerabilidade já existe no banco e aparece novamente no scan atual.
    *   *Last Seen:* Atualizado para a data do scan atual.
3.  **FIXED (Corrigida):** Vulnerabilidade existe no banco (como OPEN) mas **não** aparece no scan atual.
    *   *Status:* Muda para FIXED.
    *   *Fix Date:* Data do scan atual.
4.  **REOPENED (Reaberta):** Vulnerabilidade estava FIXED no banco e reaparece no scan atual.
    *   *Status:* Muda para REOPENED.
    *   *Last Seen:* Data do scan atual.
    *   *Fix Date:* Removido (None).

### Identificação Única (Fingerprint)
Para garantir que a mesma vulnerabilidade seja rastreada ao longo do tempo, geramos um "Fingerprint" (Hash SHA-256) combinando:
`HOST + PLUGIN_ID + PROTOCOL + PORT`

---

## 🛠️ Manutenção

### Resetar o Banco de Dados
Se você importou dados com datas erradas e quer começar do zero:

1. Delete o arquivo `vuln_manager.db`.
2. Execute `uv run python -m app.main init`.
3. Reimporte os scans na ordem cronológica correta, sempre usando `--date`.


---

## 📚 Documentação Técnica

### Arquitetura do Projeto

O projeto segue uma arquitetura em camadas para facilitar a manutenção e testes.

```
.
├── app
│   ├── cli.py                  # Interface de Linha de Comando (Typer)
│   ├── main.py                 # Ponto de entrada da aplicação
│   ├── core                    # Configurações globais
│   │   ├── config.py           # Variáveis de ambiente (.env)
│   │   ├── database.py         # Conexão SQLAlchemy e Sessão
│   │   └── logging.py          # Configuração de Logs (Rich)
│   ├── models                  # Modelos do Banco de Dados (ORM)
│   │   ├── vulnerability.py    # Tabela principal de vulnerabilidades
│   │   └── scan_metadata.py    # Tabela de histórico de arquivos
│   ├── repositories            # Camada de Acesso a Dados (SQL)
│   │   ├── vulnerability_repo.py # Queries de Insert/Update/Select
│   │   └── scan_repo.py        # Queries de Metadados
│   └── services                # Regras de Negócio
│       ├── file_parser.py      # Leitura e normalização do Excel/Pandas
│       ├── hash_generator.py   # Criação do Fingerprint (SHA-256)
│       └── scan_processor.py   # Lógica de correlação (Set Math)
├── .env                        # Configurações locais (DB URL)
└── pyproject.toml              # Dependências do projeto
```

### Conceitos Chave

#### 1. Fingerprint (Hash Único)
Para evitar duplicidade, geramos um ID único (SHA-256) para cada vulnerabilidade baseado em:
`HOST + PLUGIN_ID + PROTOCOL + PORT`

Isso garante que se o IP mudar, mas o host for o mesmo (DNS), ou se o nome da vulnerabilidade mudar levemente, o sistema ainda tenta rastrear corretamente (desde que os campos chave sejam consistentes).

#### 2. Lógica de Correlação (Set Math)
Para performance, não iteramos linha a linha no banco. Carregamos os hashes em memória (Sets) e fazemos operações matemáticas de conjunto:
- `Novas` = Scan Atual - Banco
- `Corrigidas` = Banco (Abertas) - Scan Atual
- `Mantidas` = Intersecção entre Banco e Scan Atual

### 🛠️ Como Adicionar Funcionalidades

#### Adicionar suporte a CSV ou XML
1. Crie um método novo em `app/services/file_parser.py` (ex: `parse_csv`).
2. Atualize o `app/services/scan_processor.py` para detectar a extensão do arquivo e chamar o parser correto.

#### Adicionar novos campos na tabela
1. Edite `app/models/vulnerability.py` adicionando a coluna (ex: `severity: Mapped[str]`).
2. Como estamos usando SQLite simples sem Alembic (nesta versão), delete o arquivo `.db` e rode `init` novamente (em dev) ou crie um script SQL para `ALTER TABLE`.

#### Criar novos relatórios CLI
1. Abra `app/cli.py`.
2. Crie uma nova função decorada com `@app.command()`.
3. Use o `get_db()` para pegar a sessão e faça suas queries usando os Repositories ou SQLAlchemy direto.