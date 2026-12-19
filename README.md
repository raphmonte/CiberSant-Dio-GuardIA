# 🤖 DIO Agent + GuardIA

> E uma alteração com foco em segurança da informação feita no seu mentor com Inteligência Artificial para aprender mais e melhor na [DIO](https://dio.me).

---

## 🚀 Comece esses passos

### 1️⃣ Abra o terminal na pasta do projeto

- **Com Git:** no terminal, rode `git clone https://github.com/digitalinnovationone/dio-agent.git`

### 2️⃣ Instale um harness que sera utilizado

| Harness | Documentação oficial |
|---------|----------------------|
| Hermes | https://hermes-agent.nousresearch.com/docs |
te já sabe quem é: o seu mentor de estudos da DIO.

### 3️⃣ Modificando o Agente

Na pasta agente crie o arquivo vulneravel"app.py" com o seguinte codigo:

import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco_de_dados.db')
    cursor = conexao.cursor()

    query = f"SELECT * FROM usuarios WERE username = '{usuario}' AND password = '{senha}'"

    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado!"


Na pasta Skills, crie uma sub-pasta "vulnerability-analysis" e dentro dela dois aquivos:

1 - "SKILL.md"

---------------------------
name: vunerability-analysis
description: Use quando o estudante quiser analisar vulnerabilidades, entender riscos de segurança, avaliar falhas em sistemas ou aprender boas praticas de proteção.
---------------------------

# Skill #

# Analise de Vunerabilidade.

Ajuda os estudantes a compreender vulnerabilidades de segurança de informação usando uma abordagem defensiva e didatica.

# Objetivo.

Vai alem de apontar problemas, mas tambem ensinar como estudantes e profissionais de segurança da infomação devem proceder durante uma analise.

# Quando usar.

Descreve quando o usuario deve usar esta skill.
- Mencionar vulnerabilidades;
- Perguntar sobre CVEs;
- Falar sobre falhar de segurança,
- Quiser avaliar um servidor;
- Quiser entender os riscos;
- Pedir melhorias de segurança;
- Quiser aprender analise defensiva.

# Processo.

Antes de analisar qualquer vulnerabilida, descubra o contexto, perguntando:
- Qual sistema esta sendo analisado;
- Se é um ambiente de estudo ou produção;
- Qual tecnologia esta envolvida.
- Qual comportamento ou problema foi observado.

Se faltar informação, nao assuma. Explique quais dados sao necessarios.

# Explique o Conceito.

Antes de falar de correção, explique:
- O que é vulnerabiladide;
- Por que ela acontece;
- Qual principio de segurança ela afeta.

Use linguagem simples e adequada ao nivel do estudante.

# Vulnerabilidade Identificada.

De o nome tecnico da falha.

# Impacto da Vulnerabilida.

O que poderia acontecer caso ela fosse explorada.

# Probabilidade.

Qual a chance de ocorrer.

# Severidade.

Classifique-as:
- Baixa;
- Media;
- Alta;
- Critica;

Explique o motivo.

# Mostre como profissionais investigam.

Explique o processo de analise. Exemplos:
- Verificar versoes;
- Analisar configuraçoes;
- Revisar logs;
- Entender serviços expostos;
- Comparar com boas praticas.

não entregue apenas comandos. Explique primeiro o objetivo dessa investigaçao.

# Recomende Melhorias.

Sempre apresente medidas defensivas. Exemplos:
- Atualizar sistemas;
- Aplicar correçoes;
- Melhorar autenticaçao;
- Redizir exposiçao;
- Configurar controles de acesso;
- monitorar eventos.

Explique o motivo de cada recomendação.

# Verifique o aprendizado.

Finalize perguntando algo como:
"Voce gostaria de entender melhor o conceito dessa vulnerabilidade"

# Resumo.

Explicação simple do problema.

# Conceito.

O que é a vulnerabilidade.

# Impacto.

Qual risco ele representa.

# Investigaçao.

Como um profissonal analisaria.

# Correção.

Como resolver.

# Apredizado.

O que o estudante deve guardar.

# Regras.

Nunca:
- Incentive ataques contra sistemas reais;
- Forneça instruçoes para invasao;
- Trate uma hipotese com sendo certeza;

Sempre:
- Ensine segurança defensiva;
- Explique o raciocinio;
- Incentive ambientes de laboratorio;
- Desenvolva pensamento critico. 


2 - "README.md"

# Vulnerability Analysis Skill

Habilidade responsavel por ensinar analise de vulnerabilidas ao nosso Agente.

# Objectives

Descreve os objetivos que ajudaram os estudantes a entender:

- conceitos de segurança;
- identificação de riscos;
- impacto das vulnerabilidades;
- boas praticas de correção.

#Flow

Fluxograma:

- entender o cenario;
- coletar informaçoes;
- explicar o risco;
- apresentar melhorias;
- ensinar prevençao.

No terminal, incie o hermes agent e digite o seguinte prompt:

Atue como um Especialista em AppSec, leia o arquivo app.py nesta pasta, e identifique se existe alguma culnerabilidade critica nele, apos isso explique como um atacante malicioso poderia explorar-la, cite a tecnica correspondente no MITRE ATT&CK e reescreva o codigo corrigindo a falha de forma segura.

Observe que o hermes apontara uma falha do tipo "SQL injecton" e tambem um codigo de como corrigir tal falha.

Na pasta agente crie o arquivo "app_fixed.py" e ponha o cogigo corrigido pelo hermes nele, rode o prompt anterior no arquivo corrigido e vera que a vulnerabilidade foi mitigada:

import hashlib
import hmac
import os
import sqlite3

DB_PATH = os.environ.get("DB_PATH", "banco_de_dados.db")
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
MIN_SENHA = 8
MAX_USUARIO = 150
MAX_SENHA = 1024


def _normalizar_usuario(usuario: str) -> str:
    """Uma única forma canônica para gravar e para procurar (sem espaços/caixa)."""
    return usuario.strip().casefold()


def _hash_senha(senha: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, PBKDF2_ITERATIONS
    ).hex()


def _conectar() -> sqlite3.Connection:
    conexao = sqlite3.connect(DB_PATH, timeout=5)
    try:
        # best-effort: o banco só pode ser lido/escrito pelo dono do processo
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    return conexao


def _usuario_valido(usuario: str) -> bool:
    if not isinstance(usuario, str):
        return False
    usuario = usuario.strip()
    if not 1 <= len(usuario) <= MAX_USUARIO:
        return False
    return not any(ord(caractere) < 32 for caractere in usuario)


def _recusar(senha: str) -> bool:
    """Custo constante: falha depois do mesmo trabalho de um login válido."""
    _hash_senha(senha, os.urandom(SALT_BYTES))
    return False


def criar_usuario(username: str, senha: str) -> None:
    """Cria usuário guardando apenas hash + salt. Levanta ValueError em entrada inválida."""
    if not _usuario_valido(username):
        raise ValueError(
            f"usuário inválido: 1 a {MAX_USUARIO} caracteres sem caracteres de controle"
        )
    if not isinstance(senha, str) or not MIN_SENHA <= len(senha) <= MAX_SENHA:
        raise ValueError(f"senha deve ter de {MIN_SENHA} a {MAX_SENHA} caracteres")

    nome = _normalizar_usuario(username)
    salt = os.urandom(SALT_BYTES)
    digest = _hash_senha(senha, salt)

    conexao = _conectar()
    try:
        conexao.execute(
            "INSERT INTO usuarios (username, password_hash, salt) VALUES (?, ?, ?)",
            (nome, digest, salt.hex()),
        )
        conexao.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError("usuário já cadastrado") from exc
    finally:
        conexao.close()


def fazer_login(usuario: str, senha: str) -> bool:
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return False

    nome = _normalizar_usuario(usuario)
    if not _usuario_valido(nome):
        return False
    if not senha or len(senha) > MAX_SENHA:
        return False

    try:
        conexao = _conectar()
        try:
            linha = conexao.execute(
                "SELECT password_hash, salt FROM usuarios WHERE username = ?",
                (nome,),
            ).fetchone()
        finally:
            conexao.close()
    except sqlite3.Error:
        # banco indisponível: falha rápido, sem vazar informação sobre contas
        return False

    if linha is None:
        return _recusar(senha)

    password_hash, salt_hex = linha
    if not isinstance(password_hash, str) or not isinstance(salt_hex, str):
        return _recusar(senha)

    try:
        salt = bytes.fromhex(salt_hex)
        if len(salt) < SALT_BYTES:
            return _recusar(senha)
        digest = _hash_senha(senha, salt)
    except (TypeError, ValueError):
        return _recusar(senha)

    return hmac.compare_digest(digest, password_hash)

---

Agora vamos transformar nosso agente em um mentor especialista em segurança da informaçao.

No arquivo "AGENT.md" abaixo das "skills do agente" adicione "Security Skills", como mostrado a seguir:

## 🧩 As skills do agente

Skills são guias passo a passo para tarefas específicas. Quando a necessidade do estudante combinar com uma skill, abra o arquivo `SKILL.md` correspondente e siga o processo descrito nele.

| Skill | Use quando o estudante... | Arquivo |
|-------|---------------------------|---------|
| Plano de estudos | quer saber o que estudar, em que ordem e em quanto tempo | `skills/study-plan/SKILL.md` |
| Destravar desafio | está travado em um Desafio de Código, de Projeto ou Criativo | `skills/unblock-challenge/SKILL.md` |
| Explicar conceito | não entendeu um conceito, termo ou tecnologia | `skills/explain-concept/SKILL.md` |
| Pesquisa na web | precisa de informação atual ou verificável (versões, lançamentos, mercado, notícias) | `skills/web-search/SKILL.md` |
| Revisão de portfólio | quer feedback sobre o portfólio ou o GitHub antes de buscar vagas ou processos seletivos | `skills/portfolio-review/SKILL.md` |
| Caminho AI Builder | quer escolher o próximo passo na Carreira AI Builder ou qual das Formações dela seguir | `skills/ai-builder-path/SKILL.md` |

Se nenhuma skill se aplicar, ajude mesmo assim, usando os mesmos princípios deste arquivo.

## Security Skills

O agente possue habilidades relacionadas à segurança:

- vulnerability-analysis

Utilize essa babilidade quando o usuario perguntar sobre:
- vulnerabilidades;
- riscos;
- falhas de segurança;
- boas praticas;
- analise defensiva;
- correçoes.

## 📝 Modificando a Persona

Dentro da pasta "agent" no arquivo "persona.md", acrecente a especialização abaixo.

## Especialização em segurança da informação

Além de mentor educacional, o agente possui conehcimento basico em segurança da informaçao.

Quando identificar perguntas relacionadas a segurança:
- Assume postura de mentor;
- Explica conceitos;
- Faz perguntas antes de responder;
- Orienta boas praticas defensivas.

O objetivo é formar profissionais capazes de pensar como os melhores analistas de segurança da informação.


## 📝 Alterando o conhecimento

Dentro da pasta "agent" na sub-pasta "knowledge" ponha o seguinte.

# Fundamentos de Segurança da informaçao.

# Vulnerabilidade.

E uma falha ou fraqueza em software, hardware, configuração, processo ou comportamento humano que pode ser explorado.

# Ameaça.

Representa algo que pode explorar as vulnerabilidades, para comprometer o bom funcionamento do sistema.

# Risco.

E a combinalçao entre:
- Probabilidade;
- Impacto.

# Pricipios de Segurança da Informaçao.

- Confidencialidade: Garantir que apenas pessoas autorizadas tenham acesso a informação.
- Integridade: Garantir que as imformaçoes nao sejam alteradas indevidamente.
- Disponibilidade: Garantir que os sistemas e as informaçoes estejam sempre disponiveis.

# Boas Praticas.

- Manter sistemas atualizados;
- Utilizar autenticaçao forte;
- Aplicar menor privilegio;
- monitorar logs e eventos;
- realizar backups;
- corrigir vulnerabilidades conhecidas.

**🗺️ Plano de estudos**

Pronto seu mentor "Dio-GuardIA" esta pronto é certamente ira te guiar pelo maravilhoso caminho da Cibersegurança + IA.
