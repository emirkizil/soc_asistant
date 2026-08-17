"""Fernet ile şifreli sır saklama (v3 Bölüm 4).

`encrypt_secret` / `decrypt_secret` sadece string ile çalışır — DB kolonuna
düz string yazılır (cipher metni). Anahtar `.env`'deki
`SECRET_ENCRYPTION_KEY`; ilk çalıştırmadan önce üret:

    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

Anahtar tanımlı değilse `encrypt_secret` çağrısında hata verir — sessiz
düz metin sızıntısı YOK.
"""
from cryptography.fernet import Fernet, InvalidToken

from app.config import settings


class SecretEncryptionKeyMissing(RuntimeError):
    pass


def _fernet() -> Fernet:
    key = settings.secret_encryption_key
    if not key:
        raise SecretEncryptionKeyMissing(
            ".env'de SECRET_ENCRYPTION_KEY tanımlı değil. Üretmek için: "
            "python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
    try:
        return Fernet(key.encode())
    except ValueError as e:
        raise SecretEncryptionKeyMissing(
            f"SECRET_ENCRYPTION_KEY geçersiz Fernet anahtarı: {e}"
        ) from e


def encrypt_secret(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode()


def decrypt_secret(cipher: str) -> str:
    try:
        return _fernet().decrypt(cipher.encode()).decode()
    except InvalidToken as e:
        raise SecretEncryptionKeyMissing(
            "Şifreli veri açılamadı — anahtar değişmiş olabilir"
        ) from e
