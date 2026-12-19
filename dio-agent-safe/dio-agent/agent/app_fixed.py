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