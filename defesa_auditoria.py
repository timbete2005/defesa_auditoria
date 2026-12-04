"""
Controles defensivos contra ataques de força bruta em autenticação:
1. Verificação de política mínima de senha.
2. Derivação segura de hash com PBKDF2-HMAC-SHA256 e salt aleatório.
3. Controle de taxa / bloqueio temporário (lockout) após falhas consecutivas.
"""

from dataclasses import dataclass, field
import hashlib
import hmac
import secrets
import time


def avaliar_politica_senha(senha: str) -> list[str]:
    """Retorna uma lista de não conformidades de política para a senha informada."""
    problemas: list[str] = []
    if len(senha) < 12:
        problemas.append("A senha deve ter pelo menos 12 caracteres.")
    if not any(c.isupper() for c in senha):
        problemas.append("Inclua ao menos uma letra maiúscula.")
    if not any(c.islower() for c in senha):
        problemas.append("Inclua ao menos uma letra minúscula.")
    if not any(c.isdigit() for c in senha):
        problemas.append("Inclua ao menos um dígito.")
    if not any(not c.isalnum() for c in senha):
        problemas.append("Inclua ao menos um caractere especial.")
    return problemas


def gerar_hash_senha(senha: str) -> tuple[bytes, bytes]:
    """Gera salt aleatório e hash PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, 200_000)
    return salt, digest


def verificar_hash_senha(senha: str, salt: bytes, digest_esperado: bytes) -> bool:
    """Compara o hash em tempo constante para evitar ataques de temporização."""
    digest_atual = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(digest_atual, digest_esperado)


@dataclass
class ProtetorAutenticacao:
    """Aplica bloqueio temporário após excesso de tentativas inválidas."""

    max_tentativas: int = 3
    bloqueio_segundos: int = 30
    _falhas: dict[str, int] = field(default_factory=dict)
    _bloqueado_ate: dict[str, float] = field(default_factory=dict)

    def autenticar(self, usuario: str, senha: str, salt: bytes, digest: bytes) -> str:
        agora = time.monotonic()
        if agora < self._bloqueado_ate.get(usuario, 0.0):
            return "BLOQUEADO: conta temporariamente bloqueada por excesso de falhas."

        if verificar_hash_senha(senha, salt, digest):
            self._falhas.pop(usuario, None)
            self._bloqueado_ate.pop(usuario, None)
            return "SUCESSO: autenticação válida."

        falhas = self._falhas.get(usuario, 0) + 1
        self._falhas[usuario] = falhas
        if falhas >= self.max_tentativas:
            self._bloqueado_ate[usuario] = agora + self.bloqueio_segundos
            self._falhas[usuario] = 0
            return (
                f"BLOQUEADO: limite de {self.max_tentativas} tentativas atingido "
                f"({self.bloqueio_segundos}s de espera)."
            )
        return f"NEGADO: credencial inválida (falha {falhas}/{self.max_tentativas})."


def main() -> None:
    senha_fraca = "123456"
    senha_forte = "S3gur@nca-DIO!2026"

    print("=== Auditoria de Política de Senha ===")
    print("Senha fraca:", avaliar_politica_senha(senha_fraca))
    print("Senha forte:", avaliar_politica_senha(senha_forte) or ["Conforme"])

    salt, digest = gerar_hash_senha(senha_forte)
    protetor = ProtetorAutenticacao(max_tentativas=3, bloqueio_segundos=10)

    print("\n=== Simulação de Proteção contra Força Bruta ===")
    for tentativa in ["errada1", "errada2", "errada3", senha_forte]:
        print(protetor.autenticar("aluno_dio", tentativa, salt, digest))


if __name__ == "__main__":
    main()
